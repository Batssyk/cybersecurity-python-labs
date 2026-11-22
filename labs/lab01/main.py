from labs.lab01.task1 import analyze_passwords
from labs.lab01.task2 import check_access
from labs.lab01.task3 import main as run_task3
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


def main() -> None:
    print(f"Студент: {STUDENT_NAME}")
    print(f"Група: {GROUP_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")
    print("=" * 66)
    analyze_passwords()
    print("\n" + "=" * 66)
    check_access()
    print("\n" + "=" * 66)
    run_task3()


if __name__ == "__main__":
    main()
