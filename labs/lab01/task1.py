import random
import string

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


def analyze_passwords() -> None:
    passwords = [
        "password123",
        "Qwerty!2023",
        "admin",
        "MyP@ssword",
        "123456",
        "SecurePass!",
        "test",
        "P@ssword123",
        "welcome",
        "StrongP@ss1",
    ]
    criteria = {
        "min_length": 8,
        "require_digits": True,
        "require_upper": True,
        "require_special": True,
    }
    forbidden_passwords = {
        "password",
        "123456",
        "admin",
        "test",
        "welcome",
        "qwerty",
    }

    initial_length = len(passwords)
    random_indices = [random.randrange(initial_length) for _ in range(3)]
    for idx in random_indices:
        passwords.append(passwords[idx])

    print(
        f"Аналізатор паролів | {STUDENT_NAME} ({GROUP_NAME}), варіант {VARIANT_NUMBER}"
    )
    print(
        f"{'№':<4} | {'Пароль':<16} | {'Довжина':<8} | {'Унікальний':<11} | {'Надійність'}"
    )
    print("-" * 66)

    min_len = criteria["min_length"]
    for number, pwd in enumerate(passwords, start=1):
        length_ok = len(pwd) >= min_len
        has_digit = any(ch.isdigit() for ch in pwd)
        has_upper = any(ch.isupper() for ch in pwd)
        has_lower = any(ch.islower() for ch in pwd)
        has_special = any(ch in string.punctuation for ch in pwd)

        is_forbidden = pwd.lower() in forbidden_passwords or not length_ok
        digit_ok = (not criteria["require_digits"]) or has_digit
        upper_ok = (not criteria["require_upper"]) or has_upper
        special_ok = (not criteria["require_special"]) or has_special
        meets_all = length_ok and digit_ok and upper_ok and special_ok
        groups_count = sum([has_digit, has_upper, has_lower, has_special])
        is_unique = passwords.count(pwd) == 1

        if is_forbidden:
            status = "Заборонений"
        elif meets_all:
            if len(pwd) >= min_len + 4 and is_unique:
                status = "Дуже сильний"
            else:
                status = "Сильний"
        elif groups_count >= 2:
            status = "Середній"
        else:
            status = "Слабкий"

        unique_text = "Так" if is_unique else "Ні"
        print(f"{number:<4} | {pwd:<16} | {len(pwd):<8} | {unique_text:<11} | {status}")


if __name__ == "__main__":
    analyze_passwords()
