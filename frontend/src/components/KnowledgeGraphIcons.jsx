import React from 'react';
import {
  User,
  Users,
  Hash,
  Server,
  Globe,
  Folder,
  FileText,
  Terminal,
  Cpu,
  Package,
  Usb,
  Smartphone,
  MapPin,
  Calendar,
  KeyRound,
  AlertTriangle,
  Link2,
  Tag
} from 'lucide-react';

export function EntityIcon({ iconKey, className = 'w-4 h-4' }) {
  switch (iconKey) {
    case 'user':
      return <User className={className} />;
    case 'users':
      return <Users className={className} />;
    case 'hash':
      return <Hash className={className} />;
    case 'server':
      return <Server className={className} />;
    case 'globe':
      return <Globe className={className} />;
    case 'folder':
      return <Folder className={className} />;
    case 'file':
      return <FileText className={className} />;
    case 'terminal':
      return <Terminal className={className} />;
    case 'cpu':
      return <Cpu className={className} />;
    case 'package':
      return <Package className={className} />;
    case 'usb':
      return <Usb className={className} />;
    case 'smartphone':
      return <Smartphone className={className} />;
    case 'mappin':
      return <MapPin className={className} />;
    case 'calendar':
      return <Calendar className={className} />;
    case 'key':
      return <KeyRound className={className} />;
    case 'alert':
      return <AlertTriangle className={className} />;
    case 'link':
      return <Link2 className={className} />;
    default:
      return <Tag className={className} />;
  }
}
