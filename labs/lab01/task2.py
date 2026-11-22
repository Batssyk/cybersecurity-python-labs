def check_access() -> None:
    users = {
        "admin001": {
            "role": "administrator",
            "clearance": 4,
            "department": "IT",
            "active": True,
        },
        "user123": {
            "role": "analyst",
            "clearance": 2,
            "department": "Security",
            "active": True,
        },
        "guest789": {
            "role": "guest",
            "clearance": 1,
            "department": "External",
            "active": True,
        },
        "manager456": {
            "role": "manager",
            "clearance": 3,
            "department": "Operations",
            "active": True,
        },
        "contractor99": {
            "role": "contractor",
            "clearance": 1,
            "department": "External",
            "active": False,
        },
    }
    resources = [
        ("database_backup", 4),
        ("user_logs", 2),
        ("public_docs", 1),
        ("financial_reports", 3),
        ("system_config", 4),
        ("training_materials", 1),
        ("security_policies", 3),
        ("audit_logs", 4),
        ("employee_data", 3),
        ("temp_files", 1),
    ]
    security_levels = ("Public", "Internal", "Confidential", "Secret")
    blocked_users = {"contractor99", "temp_user", "suspended_acc"}

    print("Ресурси системи:")
    for res_name, res_level in resources:
        level_name = security_levels[res_level - 1]
        print(f"resource=[{res_name}] security_level=[{level_name}]")

    print("\nРезультати перевірки доступу:")
    users_to_check = [*users.keys(), "unknown_user"]
    for username in users_to_check:
        for res_name, res_level in resources:
            if username not in users:
                print(
                    f"user=[{username}] resource=[{res_name}] -> DENY (User not found)"
                )
            elif username in blocked_users:
                print(
                    f"user=[{username}] resource=[{res_name}] -> DENY (User is blocked)"
                )
            elif not users[username]["active"]:
                print(
                    f"user=[{username}] resource=[{res_name}] "
                    "-> DENY (Account inactive)"
                )
            elif users[username]["clearance"] >= res_level:
                print(f"user=[{username}] resource=[{res_name}] -> ALLOW")
            else:
                print(
                    f"user=[{username}] resource=[{res_name}] "
                    "-> DENY (Insufficient clearance)"
                )


if __name__ == "__main__":
    check_access()
