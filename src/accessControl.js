
const LEVELS = {
    PUBLIC: 0,
    EMPLOYEE: 1,
    CONFIDENTIAL: 2,
    SECRET: 3
};

function getUser(db, userId) {
    return db.prepare(`
        SELECT id, login, clearance_level, is_admin
        FROM users
        WHERE id = ?
    `).get(userId);
}

function canAccess(user, classificationLevel) {
    if (!user) {
        return false;
    }

    return user.clearance_level >= classificationLevel;
}

function checkFileAccess(db, userId, fileId) {
    const user = getUser(db, userId);

    if (!user) {
        return {
            allowed: false,
            message: 'Пользователь не найден'
        };
    }

    const file = db.prepare(`
        SELECT *
        FROM files
        WHERE id = ?
    `).get(fileId);

    if (!file) {
        return {
            allowed: false,
            message: 'Файл не найден'
        };
    }

    if (!canAccess(user, file.classification_level)) {
        return {
            allowed: false,
            message: 'Недостаточный уровень доступа к файлу'
        };
    }

    let directoryId = file.directory_id;

    while (directoryId !== null) {
        const directory = db.prepare(`
            SELECT id, parent_id, classification_level
            FROM directories
            WHERE id = ?
        `).get(directoryId);

        if (!directory) {
            return {
                allowed: false,
                message: 'Каталог не найден'
            };
        }

        if (!canAccess(user, directory.classification_level)) {
            return {
                allowed: false,
                message: 'Недостаточный уровень доступа к каталогу'
            };
        }

        directoryId = directory.parent_id;
    }

    return {
        allowed: true,
        user,
        file
    };
}

function checkDirectoryAccess(db, userId, directoryId) {
    const user = getUser(db, userId);

    if (!user) {
        return {
            allowed: false,
            message: 'Пользователь не найден'
        };
    }

    let currentId = directoryId;

    while (currentId !== null) {
        const directory = db.prepare(`
            SELECT id, parent_id, classification_level
            FROM directories
            WHERE id = ?
        `).get(currentId);

        if (!directory) {
            return {
                allowed: false,
                message: 'Каталог не найден'
            };
        }

        if (!canAccess(user, directory.classification_level)) {
            return {
                allowed: false,
                message: 'Недостаточный уровень доступа к каталогу'
            };
        }

        currentId = directory.parent_id;
    }

    return {
        allowed: true,
        user
    };
}

function logAction(db, userId, action, entityType, entityId, details = '') {
    db.prepare(`
        INSERT INTO audit_logs (
            user_id,
            action,
            entity_type,
            entity_id,
            details,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?)
    `).run(
        userId,
        action,
        entityType,
        entityId,
        details,
        Date.now()
    );
}

module.exports = {
    LEVELS,
    getUser,
    canAccess,
    checkFileAccess,
    checkDirectoryAccess,
    logAction
};
