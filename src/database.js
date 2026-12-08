
const fs = require('fs');
const path = require('path');

function initializeDatabase(db) {
    db.exec('PRAGMA foreign_keys = ON');

    const columns = db.prepare('PRAGMA table_info(users)').all();
    const columnNames = columns.map(column => column.name);

    if (!columnNames.includes('clearance_level')) {
        db.exec(`
            ALTER TABLE users
            ADD COLUMN clearance_level INTEGER NOT NULL DEFAULT 0
            CHECK(clearance_level BETWEEN 0 AND 3)
        `);
        console.log('Добавлено поле clearance_level');
    }

    if (!columnNames.includes('is_admin')) {
        db.exec(`
            ALTER TABLE users
            ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0
            CHECK(is_admin IN (0, 1))
        `);
        console.log('Добавлено поле is_admin');
    }

    db.exec(`
        CREATE TABLE IF NOT EXISTS directories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            parent_id INTEGER,
            classification_level INTEGER NOT NULL DEFAULT 0
                CHECK(classification_level BETWEEN 0 AND 3),
            created_by INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            FOREIGN KEY(parent_id) REFERENCES directories(id),
            FOREIGN KEY(created_by) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            directory_id INTEGER,
            original_name TEXT NOT NULL,
            stored_name TEXT NOT NULL UNIQUE,
            mime_type TEXT,
            size INTEGER NOT NULL DEFAULT 0,
            classification_level INTEGER NOT NULL DEFAULT 0
                CHECK(classification_level BETWEEN 0 AND 3),
            uploaded_by INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            FOREIGN KEY(directory_id) REFERENCES directories(id),
            FOREIGN KEY(uploaded_by) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            entity_id INTEGER,
            details TEXT,
            created_at INTEGER NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );

        CREATE INDEX IF NOT EXISTS idx_directories_parent
        ON directories(parent_id);

        CREATE INDEX IF NOT EXISTS idx_files_directory
        ON files(directory_id);

        CREATE INDEX IF NOT EXISTS idx_audit_logs_user
        ON audit_logs(user_id);
    `);

    const admin = db.prepare(
        'SELECT id FROM users WHERE login = ?'
    ).get('administrator');

    if (admin) {
        db.prepare(`
            UPDATE users
            SET is_admin = 1, clearance_level = 3
            WHERE id = ?
        `).run(admin.id);

        console.log('Администратор administrator настроен');
    } else {
        console.warn('Пользователь administrator пока не зарегистрирован');
    }

    const storagePath = path.join(
        __dirname,
        '..',
        'storage',
        'files'
    );

    fs.mkdirSync(storagePath, { recursive: true });

    console.log('Структура базы данных проверена');
}

module.exports = { initializeDatabase };
