"""
Unit tests for ForensiQ Phase 8.4.1 Linux Forensic Parsers.
Verifies parsing accuracy, malformed handling, comments, empty input, and provenance tracking.
"""
import pytest
from app.parsers.linux.passwd_parser import PasswdParser
from app.parsers.linux.group_parser import GroupParser
from app.parsers.linux.hosts_parser import HostsParser
from app.parsers.linux.auth_parser import AuthLogParser
from app.parsers.linux.bash_history_parser import BashHistoryParser
from app.parsers.linux.dpkg_parser import DpkgStatusParser
from app.parsers.linux.syslog_parser import SyslogParser
from app.parsers.linux.manager import LinuxArtifactParserManager


def test_passwd_parser():
    sample = """# User database
root:x:0:0:root:/root:/bin/bash
student:x:1000:1000:Student User,,,:/home/student:/bin/bash
# Malformed line below
daemon:x:1:1
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
"""
    results = PasswdParser.parse(sample, "ev-01", "passwd", "/etc/passwd")

    assert len(results) == 3
    root_ent = next(e for e in results if e["username"] == "root")
    assert root_ent["uid"] == 0
    assert root_ent["entity_type"] == "USER"
    assert root_ent["provenance"]["line_reference"] == "Line 2"
    assert root_ent["provenance"]["evidence_id"] == "ev-01"

    student_ent = next(e for e in results if e["username"] == "student")
    assert student_ent["home_directory"] == "/home/student"
    assert student_ent["login_shell"] == "/bin/bash"


def test_group_parser():
    sample = """root:x:0:
sudo:x:27:student,analyst
# Comment line
docker:x:999:student
invalid_group_format
"""
    results = GroupParser.parse(sample, "ev-02", "group", "/etc/group")

    assert len(results) == 3
    sudo_ent = next(e for e in results if e["group_name"] == "sudo")
    assert sudo_ent["entity_type"] == "GROUP"
    assert sudo_ent["gid"] == 27
    assert sudo_ent["members"] == ["student", "analyst"]
    assert sudo_ent["provenance"]["line_reference"] == "Line 2"


def test_hosts_parser():
    sample = """127.0.0.1 localhost ubuntu-box
::1     ip6-localhost ip6-loopback
192.168.1.50   internal-backup.corp backup
8.8.8.8 google-dns
# Commented line
invalid line here
"""
    results = HostsParser.parse(sample, "ev-03", "hosts", "/etc/hosts")

    assert len(results) == 4
    priv_ip = next(e for e in results if e["ip_address"] == "192.168.1.50")
    assert priv_ip["ip_classification"] == "PRIVATE"
    assert "internal-backup.corp" in priv_ip["hostnames"]

    pub_ip = next(e for e in results if e["ip_address"] == "8.8.8.8")
    assert pub_ip["ip_classification"] == "PUBLIC"
    assert "google-dns" in pub_ip["hostnames"]


def test_auth_log_parser():
    sample = """Oct 11 22:14:15 ubuntu-forensic sshd[12345]: Accepted password for student from 192.168.1.50 port 54321 ssh2
Oct 11 22:15:00 ubuntu-forensic sshd[12346]: Failed password for invalid user hacker from 10.0.0.99 port 54322 ssh2
Oct 11 22:16:10 ubuntu-forensic sudo: student : TTY=pts/0 ; PWD=/home/student ; USER=root ; COMMAND=/usr/bin/apt update
"""
    results = AuthLogParser.parse(sample, "ev-04", "auth.log", "/var/log/auth.log")

    assert len(results) == 3
    login_obs = results[0]
    assert login_obs["event_type"] == "SSH_LOGIN_SUCCESS"
    assert login_obs["username"] == "student"
    assert login_obs["source_ip"] == "192.168.1.50"
    assert login_obs["pid"] == 12345
    assert login_obs["provenance"]["line_reference"] == "Line 1"

    failed_obs = results[1]
    assert failed_obs["event_type"] == "SSH_LOGIN_FAILURE"
    assert failed_obs["username"] == "hacker"

    sudo_obs = results[2]
    assert sudo_obs["event_type"] == "SUDO_COMMAND_EXECUTION"
    assert sudo_obs["command"] == "/usr/bin/apt update"


def test_bash_history_parser():
    sample = """pwd
ls -la
cd Downloads
ssh student@192.168.1.50
cat download.txt
"""
    results = BashHistoryParser.parse(sample, "ev-05", ".bash_history", "/home/student/.bash_history")

    assert len(results) == 5

    first_cmd = results[0]
    assert first_cmd["entity_type"] == "COMMAND"
    assert first_cmd["command"] == "pwd"
    assert first_cmd["sequence_number"] == 1
    # Check that timestamp is None when no epoch is present (strictly no fabrication)
    assert first_cmd["timestamp_epoch"] is None
    assert first_cmd["timestamp_available"] is False

    ssh_cmd = results[3]
    assert ssh_cmd["command"] == "ssh student@192.168.1.50"
    assert ssh_cmd["sequence_number"] == 4


def test_dpkg_parser():
    sample = """Package: curl
Status: install ok installed
Priority: optional
Section: web
Architecture: amd64
Version: 7.81.0-1ubuntu1.15

Package: python3
Status: install ok installed
Priority: important
Section: python
Architecture: amd64
Version: 3.10.6-1~22.04
"""
    results = DpkgStatusParser.parse(sample, "ev-06", "status", "/var/lib/dpkg/status")

    assert len(results) == 2
    curl = next(e for e in results if e["package_name"] == "curl")
    assert curl["entity_type"] == "PACKAGE"
    assert curl["version"] == "7.81.0-1ubuntu1.15"
    assert curl["is_installed"] is True
    assert curl["provenance"]["line_reference"] == "Lines 1-6"


def test_syslog_parser():
    sample = """Oct 11 22:00:01 ubuntu CRON[2012]: (root) CMD (   test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; })
Oct 11 22:05:00 ubuntu systemd[1]: Starting Daily apt upgrade and clean activities...
"""
    results = SyslogParser.parse(sample, "ev-07", "syslog", "/var/log/syslog")

    assert len(results) == 2
    assert any(e["entity_type"] == "PROCESS" and e["process_name"] == "CRON" for e in results)
    assert any(e["entity_type"] == "PROCESS" and e["process_name"] == "systemd" for e in results)


def test_parser_manager_auto_dispatch():
    manager = LinuxArtifactParserManager()

    # Passwd detection
    res1 = manager.parse_artifact("root:x:0:0:root:/root:/bin/bash\n", "ev-1", "passwd", "/etc/passwd")
    assert len(res1) == 1
    assert res1[0]["username"] == "root"

    # Hosts detection
    res2 = manager.parse_artifact("127.0.0.1 localhost\n", "ev-2", "hosts", "/etc/hosts")
    assert len(res2) >= 1
    assert any(e.get("ip_address") == "127.0.0.1" for e in res2)

    # Bash history detection
    res3 = manager.parse_artifact("whoami\nls\n", "ev-3", ".bash_history", "/home/student/.bash_history")
    assert len(res3) == 2

    # Unknown file returns empty list
    res_none = manager.parse_artifact("random content", "ev-4", "unknown.dat", "/tmp/unknown.dat")
    assert res_none == []
