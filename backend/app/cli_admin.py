import asyncio
import sys
import argparse
from sqlalchemy.future import select
from app.core.database import init_db, AsyncSessionLocal
from app.core.security import PasswordSecurity
from app.models.user import User, UserRole
import uuid

async def bootstrap_admin(username: str, email: str, password: str):
    """Securely creates or upgrades an administrator account without hardcoding credentials."""
    pwd_err = PasswordSecurity.validate_password_strength(password)
    if pwd_err:
        print(f"Error: {pwd_err}")
        sys.exit(1)

    await init_db()

    async with AsyncSessionLocal() as session:
        # Check if username exists
        stmt = select(User).filter(User.username == username)
        res = await session.execute(stmt)
        user = res.scalars().first()

        hashed_pwd = PasswordSecurity.hash_password(password)

        if user:
            print(f"User '{username}' exists. Upgrading to ADMIN role and updating password...")
            user.role = UserRole.ADMIN
            user.hashed_password = hashed_pwd
            user.email = email
            user.is_active = True
        else:
            print(f"Creating new Administrator account '{username}'...")
            user = User(
                id=str(uuid.uuid4()),
                username=username,
                email=email,
                hashed_password=hashed_pwd,
                role=UserRole.ADMIN,
                is_active=True
            )
            session.add(user)

        await session.commit()
        print(f"Success: Administrator '{username}' ({email}) configured.")

def main():
    parser = argparse.ArgumentParser(description="ForensiQ Admin Bootstrap Tool")
    parser.add_argument("--username", required=True, help="Admin username")
    parser.add_argument("--email", required=True, help="Admin email")
    parser.add_argument("--password", required=True, help="Admin password (min 8 chars, 1 digit, 1 upper, 1 special)")
    args = parser.parse_args()

    asyncio.run(bootstrap_admin(args.username, args.email, args.password))

if __name__ == "__main__":
    main()
