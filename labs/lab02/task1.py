import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

PBKDF2_ITERATIONS = 100_000
SALT_LENGTH = 16
SESSION_TIMEOUT_SEC = 900
EMAIL_PATTERN = re.compile(
    r"^[A-Za-z][A-Za-z0-9._-]{2,63}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"
)


class User:
    def __init__(
        self,
        username: str,
        email: str,
        password: str,
        role: str = "user",
        active: bool = True,
    ) -> None:
        if not isinstance(username, str) or not username.strip():
            raise ValueError("Ім'я користувача не може бути порожнім.")
        self.username: str = username.strip()
        self.role: str = role
        self.active: bool = active
        self.__password_salt: bytes = b""
        self.__password_hash: bytes = b""
        self.email = email
        self.set_password(password)

    @property
    def email(self) -> str:
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        if not isinstance(value, str) or not EMAIL_PATTERN.fullmatch(value):
            raise ValueError(f"Некоректний формат email: {value!r}")
        self._email = value

    def set_password(self, password: str) -> None:
        if not isinstance(password, str) or not password:
            raise ValueError("Пароль не може бути порожнім.")
        salt = os.urandom(SALT_LENGTH)
        password_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode(),
            salt,
            PBKDF2_ITERATIONS,
        )
        self.__password_salt = salt
        self.__password_hash = password_hash

    def check_password(self, password: str) -> bool:
        if not isinstance(password, str) or not password:
            return False
        candidate_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode(),
            self.__password_salt,
            PBKDF2_ITERATIONS,
        )
        return hmac.compare_digest(candidate_hash, self.__password_hash)

    def deactivate(self) -> None:
        self.active = False

    def __str__(self) -> str:
        status = "active" if self.active else "inactive"
        return (
            f"User(username={self.username!r}, email={self.email!r}, "
            f"role={self.role!r}, status={status})"
        )


class Admin(User):
    def __init__(
        self,
        username: str,
        email: str,
        password: str,
        permissions: set[str] | list[str] | None = None,
        active: bool = True,
    ) -> None:
        super().__init__(
            username=username,
            email=email,
            password=password,
            role="admin",
            active=active,
        )
        self.permissions: set[str] = set(permissions) if permissions else set()

    def grant_permission(self, permission: str) -> None:
        if not isinstance(permission, str) or not permission.strip():
            raise ValueError("Назва дозволу не може бути порожньою.")
        self.permissions.add(permission.strip())

    def revoke_permission(self, permission: str) -> None:
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        return permission in self.permissions

    def __str__(self) -> str:
        perms = ", ".join(sorted(self.permissions)) if self.permissions else "none"
        status = "active" if self.active else "inactive"
        return (
            f"Admin(username={self.username!r}, email={self.email!r}, "
            f"status={status}, permissions=[{perms}])"
        )


class Session:
    def __init__(
        self,
        ip: str,
        login_time: datetime | None = None,
        last_activity: datetime | None = None,
    ) -> None:
        now = datetime.now(UTC)
        self.ip: str = ip
        self.login_time: datetime = login_time or now
        self.last_activity: datetime = last_activity or self.login_time

    def touch(self) -> None:
        self.last_activity = datetime.now(UTC)

    def is_active(self, timeout_sec: int) -> bool:
        if (
            not isinstance(timeout_sec, int)
            or isinstance(timeout_sec, bool)
            or timeout_sec <= 0
        ):
            raise ValueError("timeout_sec має бути додатним цілим числом.")
        elapsed = datetime.now(UTC) - self.last_activity
        return elapsed <= timedelta(seconds=timeout_sec)


@dataclass
class AuditEntry:
    timestamp: datetime
    username: str
    action: str


class AuditLog:
    def __init__(self) -> None:
        self.entries: list[AuditEntry] = []

    def add_log(self, username: str, action: str) -> None:
        entry = AuditEntry(
            timestamp=datetime.now(UTC),
            username=username,
            action=action,
        )
        self.entries.append(entry)

    def show_all(self) -> None:
        for entry in self.entries:
            ts = entry.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
            print(f"[{ts}] user={entry.username} action={entry.action}")


class UserAccount:
    ALLOWED_KEYS = ("user", "session", "audit_log", "email", "role", "active")

    def __init__(
        self,
        user: User,
        session: Session | None = None,
        audit_log: AuditLog | None = None,
    ) -> None:
        if not isinstance(user, User):
            raise TypeError("user має бути екземпляром класу User.")
        if session is not None and not isinstance(session, Session):
            raise TypeError("session має бути екземпляром Session або None.")
        if audit_log is not None and not isinstance(audit_log, AuditLog):
            raise TypeError("audit_log має бути екземпляром класу AuditLog.")
        self.user: User = user
        self.session: Session | None = session
        self.audit_log: AuditLog = audit_log if audit_log is not None else AuditLog()

    def login(self, username: str, password: str, ip: str) -> bool:
        if (
            self.user.active
            and self.user.username == username
            and self.user.check_password(password)
        ):
            self.session = Session(ip=ip)
            self.session.touch()
            self.audit_log.add_log(username, "login_success")
            return True
        self.audit_log.add_log(username, "login_failure")
        return False

    def is_authenticated(self) -> bool:
        if self.session is None:
            return False
        return self.session.is_active(SESSION_TIMEOUT_SEC)

    def logout(self) -> None:
        self.session = None
        self.audit_log.add_log(self.user.username, "logout")

    def __getitem__(self, key: str):
        if key not in self.ALLOWED_KEYS:
            raise KeyError(f"Невідомий або заборонений ключ: {key!r}")
        if key == "user":
            return self.user
        if key == "session":
            return self.session
        if key == "audit_log":
            return self.audit_log
        if key == "email":
            return self.user.email
        if key == "role":
            return self.user.role
        return self.user.active

    def __setitem__(self, key: str, value) -> None:
        if key not in self.ALLOWED_KEYS:
            raise KeyError(f"Невідомий або заборонений ключ: {key!r}")
        if key == "user":
            if not isinstance(value, User):
                raise TypeError("Значення для 'user' має бути типу User.")
            self.user = value
        elif key == "session":
            if value is not None and not isinstance(value, Session):
                raise TypeError("Значення для 'session' має бути Session або None.")
            self.session = value
        elif key == "audit_log":
            if not isinstance(value, AuditLog):
                raise TypeError("Значення для 'audit_log' має бути AuditLog.")
            self.audit_log = value
        elif key == "email":
            if not isinstance(value, str):
                raise TypeError("Значення для 'email' має бути рядком.")
            self.user.email = value
        elif key == "role":
            if not isinstance(value, str):
                raise TypeError("Значення для 'role' має бути рядком.")
            self.user.role = value
        elif key == "active":
            if not isinstance(value, bool):
                raise TypeError("Значення для 'active' має бути типу bool.")
            self.user.active = value


def run_demo() -> None:
    print("=== Демонстрація моделі користувача та облікового запису ===")
    user = User("serhii_kb", "serhii.batsyk@lpnu.ua", "StrongPass!2026")
    account = UserAccount(user)
    print(f"Створено користувача: {account['user']}")

    failed_login = account.login("serhii_kb", "WrongPass", "192.168.1.10")
    print(
        f"Невдалий вхід: {failed_login} | "
        f"Автентифікований: {account.is_authenticated()}"
    )

    ok_login = account.login("serhii_kb", "StrongPass!2026", "192.168.1.10")
    print(f"Успішний вхід: {ok_login} | Автентифікований: {account.is_authenticated()}")

    account["email"] = "new_mail.2026@security.ua"
    print(f"Оновлений email через __setitem__: {account['email']}")

    try:
        account["email"] = "1bad@invalid"
    except ValueError as error:
        print(f"Валідація email спрацювала: {error}")

    try:
        _ = account["__password_hash"]
    except KeyError as error:
        print(f"Захист приватного ключа спрацював: {error}")

    try:
        account["active"] = "yes"
    except TypeError as error:
        print(f"Перевірка типу __setitem__ спрацювала: {error}")

    admin = Admin(
        "root_admin",
        "admin_sec@lpnu.ua",
        "AdminPass#2026",
        ["read_logs"],
    )
    admin.grant_permission("ban_ip")
    admin.grant_permission("edit_rules")
    admin.revoke_permission("read_logs")
    print(f"Адміністратор: {admin}")
    print(f"Право 'ban_ip': {admin.has_permission('ban_ip')}")
    print(f"Право 'read_logs': {admin.has_permission('read_logs')}")

    if account.session is not None:
        account.session.last_activity = datetime.now(UTC) - timedelta(
            seconds=SESSION_TIMEOUT_SEC + 60
        )
    print(f"Автентифікований після завершення таймауту: {account.is_authenticated()}")

    account.login("serhii_kb", "StrongPass!2026", "192.168.1.15")
    account.logout()
    print(f"Автентифікований після logout: {account.is_authenticated()}")

    print("\n=== Журнал аудиту (AuditLog) ===")
    account.audit_log.show_all()
