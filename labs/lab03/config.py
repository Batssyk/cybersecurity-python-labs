APP_TITLE = "Реєстр вразливостей вебзастосунку"
APP_DESCRIPTION = (
    "Навчальний Web API (Варіант 1) для обліку знахідок перевірки "
    "вебзастосунку. Категорія визначає компонент (web, api, database), "
    "value — оцінку небезпеки в одиницях score у діапазоні 0..10 "
    "(поріг критичності: 7.0), status — стан опрацювання "
    "(new, in_progress, done)."
)
VALUE_UNIT = "score"
VALUE_MIN = 0.0
VALUE_MAX = 10.0
VALUE_THRESHOLD = 7.0
ALLOWED_STATUSES = ("new", "in_progress", "done")
BULK_MIN_ITEMS = 1
BULK_MAX_ITEMS = 100
DEFAULT_LIMIT = 20
MAX_LIMIT = 100
