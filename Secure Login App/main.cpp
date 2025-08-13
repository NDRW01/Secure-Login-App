#include <iostream>
#include <sqlite3.h>
#include <string>
#include <argon2.h>
#include <vector>
#include <random>
#include <sstream>
#include <iomanip>



using namespace std;

sqlite3* db;
char* errMsg = nullptr;

// Generate a random salt of given length
std::string generateSalt(size_t length = 16) {
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis(0, 255);

    std::string salt;
    salt.reserve(length);
    for (size_t i = 0; i < length; i++) {
        salt += static_cast<char>(dis(gen));
    }
    return salt;
}

// Convert binary data to hex string for storage
std::string toHex(const unsigned char* data, size_t length) {
    std::stringstream ss;
    ss << std::hex << std::setfill('0');
    for (size_t i = 0; i < length; i++) {
        ss << std::setw(2) << (int)(unsigned char)data[i];
    }
    return ss.str();
}

// Argon2 hash function that returns hex encoded hash and outputs salt used
std::string argon2Hash(const std::string& password, std::string& outSalt) {
    const size_t saltLength = 16;
    outSalt = generateSalt(saltLength);

    const size_t hashLength = 32;
    unsigned char hash[hashLength];

    int result = argon2i_hash_raw(
        2,          // iterations
        1 << 16,    // memory (64 MB)
        1,          // parallelism
        password.data(),
        password.size(),
        outSalt.data(),
        saltLength,
        hash,
        hashLength
    );

    if (result != ARGON2_OK) {
        throw std::runtime_error("Argon2 hashing failed");
    }

    return toHex(hash, hashLength);
}


bool openDatabase() {
    int rc = sqlite3_open("users.db", &db);
    if (rc != SQLITE_OK) {
        cerr << "❌ Can't open database: " << sqlite3_errmsg(db) << endl;
        return false;
    }
    return true;
}

void closeDatabase() {
    sqlite3_close(db);
}

void createTable() {
    const char* sql = R"(
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        salt TEXT NOT NULL,
        created_at TEXT NOT NULL,
        failed_attempts INTEGER DEFAULT 0,
        last_attempt_time INTEGER DEFAULT 0
    	);
    )";


    int rc = sqlite3_exec(db, sql, nullptr, nullptr, &errMsg);
    if (rc != SQLITE_OK) {
        cerr << "❌ SQL error: " << errMsg << endl;
        sqlite3_free(errMsg);
    }
}

void registerUser() {
    string username, password;
    cout << "Choose a username: ";
    cin >> username;
    cout << "Choose a password: ";
    cin >> password;

    string salt, hash;
    try {
        hash = argon2Hash(password, salt);
    } catch (const std::exception& e) {
        cerr << "❌ " << e.what() << endl;
        return;
    }

    string sql = "INSERT INTO users (username, password_hash, salt, created_at) VALUES (?, ?, ?, ?);";

    sqlite3_stmt* stmt;
    int rc = sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr);
    if (rc != SQLITE_OK) {
        cerr << "❌ Failed to prepare statement: " << sqlite3_errmsg(db) << endl;
        return;
    }

    time_t now = time(nullptr);
    string createdAt = ctime(&now);
    createdAt.pop_back(); // Remove trailing newline

    // Bind all parameters before step
    sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, salt.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, createdAt.c_str(), -1, SQLITE_TRANSIENT);

    if (sqlite3_step(stmt) == SQLITE_DONE) {
        cout << "✅ Account created successfully!" << endl;
    } else {
        cout << "❌ Username already taken or error occurred: " << sqlite3_errmsg(db) << endl;
    }

    sqlite3_finalize(stmt);
}



void loginUser() {
    string username, password;
    cout << "Enter username: ";
    cin >> username;
    cout << "Enter password: ";
    cin >> password;

    string sql = "SELECT password_hash, salt, failed_attempts, last_attempt_time FROM users WHERE username = ?;";
    sqlite3_stmt* stmt;

    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);

        if (sqlite3_step(stmt) == SQLITE_ROW) {
            string storedHash = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
            string salt = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
            int failedAttempts = sqlite3_column_int(stmt, 2);
            time_t lastAttempt = sqlite3_column_int(stmt, 3);
            sqlite3_finalize(stmt);

            time_t now = time(nullptr);

            if (failedAttempts >= 5 && (now - lastAttempt < 60)) {
                cout << "⏳ Account temporarily locked. Try again in " << (60 - (now - lastAttempt)) << " seconds.\n";
                return;
            }

            // Compute Argon2 hash of entered password
            const size_t hashLength = 32;
            unsigned char hash[hashLength];

            int res = argon2i_hash_raw(
                2, 1 << 16, 1,
                password.data(), password.size(),
                salt.data(), salt.size(),
                hash, hashLength
            );

            if (res != ARGON2_OK) {
                cerr << "❌ Argon2 error.\n";
                return;
            }

            string computedHash = toHex(hash, hashLength);

            if (computedHash == storedHash) {
                cout << "✅ Logged in successfully!\n";

                // Reset failed attempts
                string resetSql = "UPDATE users SET failed_attempts = 0, last_attempt_time = ? WHERE username = ?;";
                sqlite3_stmt* resetStmt;
                if (sqlite3_prepare_v2(db, resetSql.c_str(), -1, &resetStmt, nullptr) == SQLITE_OK) {
                    sqlite3_bind_int64(resetStmt, 1, now);
                    sqlite3_bind_text(resetStmt, 2, username.c_str(), -1, SQLITE_TRANSIENT);
                    sqlite3_step(resetStmt);
                    sqlite3_finalize(resetStmt);
                }
            } else {
                cout << "❌ Incorrect password.\n";

                // Increment failed attempts
                string failSql = "UPDATE users SET failed_attempts = failed_attempts + 1, last_attempt_time = ? WHERE username = ?;";
                sqlite3_stmt* failStmt;
                if (sqlite3_prepare_v2(db, failSql.c_str(), -1, &failStmt, nullptr) == SQLITE_OK) {
                    sqlite3_bind_int64(failStmt, 1, now);
                    sqlite3_bind_text(failStmt, 2, username.c_str(), -1, SQLITE_TRANSIENT);
                    sqlite3_step(failStmt);
                    sqlite3_finalize(failStmt);
                }
            }

        } else {
            cout << "❌ Username not found.\n";
            sqlite3_finalize(stmt);
        }
    } else {
        cerr << "❌ Failed to prepare login statement: " << sqlite3_errmsg(db) << endl;
    }
}



void deleteUser() {
    string username, password;
    cout << "Enter your username: ";
    cin >> username;
    cout << "Enter your password: ";
    cin >> password;

    // Step 1: Retrieve stored hash and salt for username
    string sql = "SELECT password_hash, salt FROM users WHERE username = ?;";
    sqlite3_stmt* stmt;

    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);

        if (sqlite3_step(stmt) == SQLITE_ROW) {
            string storedHash = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
            string salt = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
            sqlite3_finalize(stmt);

            // Step 2: Hash entered password with salt and compare
            const size_t hashLength = 32;
            unsigned char computedHash[hashLength];
            int res = argon2i_hash_raw(
                2,
                1 << 16,
                1,
                password.data(),
                password.size(),
                salt.data(),
                salt.size(),
                computedHash,
                hashLength
            );

            if (res != ARGON2_OK) {
                cerr << "❌ Argon2 hashing failed\n";
                return;
            }

            string computedHashHex = toHex(computedHash, hashLength);

            if (computedHashHex == storedHash) {
                // Step 3: Delete user from DB
                string delSql = "DELETE FROM users WHERE username = ?;";
                sqlite3_stmt* delStmt;
                if (sqlite3_prepare_v2(db, delSql.c_str(), -1, &delStmt, nullptr) == SQLITE_OK) {
                    sqlite3_bind_text(delStmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
                    if (sqlite3_step(delStmt) == SQLITE_DONE) {
                        cout << "🗑️ Account deleted successfully.\n";
                    } else {
                        cout << "❌ Failed to delete account.\n";
                    }
                    sqlite3_finalize(delStmt);
                } else {
                    cerr << "❌ Failed to prepare delete statement: " << sqlite3_errmsg(db) << endl;
                }
            } else {
                cout << "❌ Incorrect username or password.\n";
            }
        } else {
            cout << "❌ Username not found.\n";
            sqlite3_finalize(stmt);
        }
    } else {
        cerr << "❌ Failed to prepare select statement: " << sqlite3_errmsg(db) << endl;
    }
}


void changePassword() {
    string username, oldPassword, newPassword;
    cout << "Username: ";
    cin >> username;
    cout << "Current password: ";
    cin >> oldPassword;

    // Step 1: Retrieve stored hash and salt for the username
    string sql = "SELECT password_hash, salt FROM users WHERE username = ?;";
    sqlite3_stmt* stmt;

    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);

        if (sqlite3_step(stmt) == SQLITE_ROW) {
            string storedHash = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
            string salt = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
            sqlite3_finalize(stmt);

            // Step 2: Hash oldPassword with stored salt and verify
            const size_t hashLength = 32;
            unsigned char oldHash[hashLength];
            int res = argon2i_hash_raw(
                2,
                1 << 16,
                1,
                oldPassword.data(),
                oldPassword.size(),
                salt.data(),
                salt.size(),
                oldHash,
                hashLength
            );

            if (res != ARGON2_OK) {
                cerr << "❌ Argon2 hashing failed\n";
                return;
            }

            string computedOldHash = toHex(oldHash, hashLength);

            if (computedOldHash != storedHash) {
                cout << "❌ Incorrect current password.\n";
                return;
            }

            // Step 3: Get new password and hash it with a new salt
            cout << "New password: ";
            cin >> newPassword;

            string newSalt, newHash;
            try {
                newHash = argon2Hash(newPassword, newSalt);
            } catch (const std::exception& e) {
                cerr << "❌ " << e.what() << endl;
                return;
            }

            // Step 4: Update database with new hash and salt
            string updateSql = "UPDATE users SET password_hash = ?, salt = ? WHERE username = ?;";
            sqlite3_stmt* updateStmt;
            if (sqlite3_prepare_v2(db, updateSql.c_str(), -1, &updateStmt, nullptr) == SQLITE_OK) {
                sqlite3_bind_text(updateStmt, 1, newHash.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(updateStmt, 2, newSalt.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(updateStmt, 3, username.c_str(), -1, SQLITE_TRANSIENT);

                if (sqlite3_step(updateStmt) == SQLITE_DONE) {
                    cout << "🔑 Password updated successfully.\n";
                } else {
                    cout << "❌ Failed to update password.\n";
                }
                sqlite3_finalize(updateStmt);
            } else {
                cerr << "❌ Failed to prepare update statement: " << sqlite3_errmsg(db) << endl;
            }

        } else {
            cout << "❌ Username not found.\n";
            sqlite3_finalize(stmt);
        }
    } else {
        cerr << "❌ Failed to prepare select statement: " << sqlite3_errmsg(db) << endl;
    }
}

void listUsers() {
    string sql = "SELECT username, created_at FROM users;";
    sqlite3_stmt* stmt;

    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) == SQLITE_OK) {
        cout << "\n👥 Registered Users:\n";
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            string username = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
            string createdAt = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
            cout << " - " << username << " (created: " << createdAt << ")\n";
        }
        sqlite3_finalize(stmt);
    } else {
        cerr << "❌ Failed to list users: " << sqlite3_errmsg(db) << endl;
    }
}



void menu() {
    while (true) {
        cout << "\n=== Login System Menu ===\n";
        cout << "1. Register\n2. Log In\n3. Delete Account\n4. Change Password\n5. List Users\n6. Exit\n";
        cout << "Select: ";
        string choice;
        cin >> choice;

        if (choice == "1") registerUser();
        else if (choice == "2") loginUser();
        else if (choice == "3") deleteUser();
        else if (choice == "4") changePassword();
	else if (choice == "5") listUsers();
	else if(choice == "6") break;
        else cout << "❌ Invalid option.\n";
    }
}



int main() {
    if (!openDatabase()) return 1;
    createTable();
    menu();
    closeDatabase();
    return 0;
}

