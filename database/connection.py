
import pymysql
from config import Config


def get_db_connection():
    return pymysql.connect(
        host=Config.DB_HOST,
        port=Config.DB_PORT,
        user=Config.DB_USER,
        password=Config.DB_PASSWORD,
        database=Config.DB_NAME,
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=False,
        connect_timeout=5
    )


def test_connection():
    connection = get_db_connection()

    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT VERSION() AS version")
            result = cursor.fetchone()

            print("Database connection successful!")
            print("MariaDB Version:", result["version"])

            cursor.execute("SHOW TABLES")
            tables = cursor.fetchall()

            print("\nDatabase Tables:")

            for table in tables:
                print("-", list(table.values())[0])

    finally:
        connection.close()


if __name__ == "__main__":
    test_connection()
