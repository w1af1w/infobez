
const express = require('express');
const multer = require('multer');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const {
    getUser,
    checkFileAccess,
    checkDirectoryAccess,
    logAction
} = require('./accessControl');

const storagePath = path.join(__dirname, '..', 'storage', 'files');

fs.mkdirSync(storagePath, { recursive: true });

const upload = multer({
    storage: multer.diskStorage({
        destination: (req, file, callback) => {
            callback(null, storagePath);
        },
        filename: (req, file, callback) => {
            const extension = path.extname(file.originalname).toLowerCase();
            callback(null, crypto.randomUUID() + extension);
        }
    }),
    limits: {
        fileSize: 100 * 1024 * 1024
    }
});

function createStorageRoutes(db, authenticateToken) {
    const router = express.Router();

    function getLevel(value) {
        const level = Number(value);

        if (!Number.isInteger(level) || level < 0 || level > 3) {
            return null;
        }

        return level;
    }

    function checkParent(userId, parentId) {
        if (parentId === null) {
            return { allowed: true };
        }

        return checkDirectoryAccess(db, userId, parentId);
    }

    router.use(authenticateToken);

    // Получение содержимого хранилища
    router.get('/', (req, res) => {
        try {
            const userId = req.user.userId;
            const parentId = req.query.parentId
                ? Number(req.query.parentId)
                : null;

            if (parentId !== null) {
                if (!Number.isInteger(parentId) || parentId <= 0) {
                    return res.status(400).json({
                        message: 'Некорректный идентификатор каталога'
                    });
                }

                const access = checkDirectoryAccess(db, userId, parentId);

                if (!access.allowed) {
                    return res.status(403).json({
                        message: access.message
                    });
                }
            }

            const directories = db.prepare(`
                SELECT id, name, parent_id, classification_level
                FROM directories
                WHERE parent_id IS ?
                ORDER BY name
            `).all(parentId);

            const files = db.prepare(`
                SELECT id, original_name, mime_type, size,
                       directory_id, classification_level
                FROM files
                WHERE directory_id IS ?
                ORDER BY original_name
            `).all(parentId);

            res.json({
                directories: directories.filter(item =>
                    checkDirectoryAccess(db, userId, item.id).allowed
                ),
                files: files.filter(item =>
                    checkFileAccess(db, userId, item.id).allowed
                )
            });
        } catch (error) {
            console.error(error);
            res.status(500).json({
                message: 'Ошибка получения содержимого хранилища'
            });
        }
    });

    // Создание каталога
    router.post('/directories', (req, res) => {
        try {
            const userId = req.user.userId;
            const name = req.body.name;
            const parentId = req.body.parentId
                ? Number(req.body.parentId)
                : null;
            const level = getLevel(req.body.classificationLevel ?? 0);

            const user = getUser(db, userId);

            if (!user) {
                return res.status(401).json({
                    message: 'Пользователь не найден'
                });
            }

            if (typeof name !== 'string' || !name.trim() || name.length > 255) {
                return res.status(400).json({
                    message: 'Укажите корректное название каталога'
                });
            }

            if (parentId !== null &&
                (!Number.isInteger(parentId) || parentId <= 0)) {
                return res.status(400).json({
                    message: 'Некорректный родительский каталог'
                });
            }

            if (level === null) {
                return res.status(400).json({
                    message: 'Уровень доступа должен быть от 0 до 3'
                });
            }

            if (level > user.clearance_level) {
                return res.status(403).json({
                    message: 'Уровень каталога выше вашего допуска'
                });
            }

            const parentAccess = checkParent(userId, parentId);

            if (!parentAccess.allowed) {
                return res.status(403).json({
                    message: parentAccess.message
                });
            }

            const now = Date.now();

            const result = db.prepare(`
                INSERT INTO directories (
                    name, parent_id, classification_level,
                    created_by, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
            `).run(name.trim(), parentId, level, userId, now, now);

            logAction(
                db, userId, 'CREATE', 'directory',
                Number(result.lastInsertRowid), name.trim()
            );

            res.status(201).json({
                message: 'Каталог создан',
                id: Number(result.lastInsertRowid)
            });
        } catch (error) {
            console.error(error);
            res.status(500).json({
                message: 'Ошибка создания каталога'
            });
        }
    });

    // Загрузка файла
    router.post('/files', upload.single('file'), (req, res) => {
        try {
            const userId = req.user.userId;
            const user = getUser(db, userId);

            if (!req.file) {
                return res.status(400).json({
                    message: 'Выберите файл'
                });
            }

            const parentId = req.body.directoryId
                ? Number(req.body.directoryId)
                : null;
            const level = getLevel(req.body.classificationLevel ?? 0);

            if (!user) {
                fs.unlinkSync(req.file.path);
                return res.status(401).json({
                    message: 'Пользователь не найден'
                });
            }

            if (parentId !== null &&
                (!Number.isInteger(parentId) || parentId <= 0)) {
                fs.unlinkSync(req.file.path);
                return res.status(400).json({
                    message: 'Некорректный каталог'
                });
            }

            if (level === null || level > user.clearance_level) {
                fs.unlinkSync(req.file.path);
                return res.status(403).json({
                    message: 'Недопустимый уровень доступа файла'
                });
            }

            const parentAccess = checkParent(userId, parentId);

            if (!parentAccess.allowed) {
                fs.unlinkSync(req.file.path);
                return res.status(403).json({
                    message: parentAccess.message
                });
            }

            const now = Date.now();

            const result = db.prepare(`
                INSERT INTO files (
                    directory_id, original_name, stored_name,
                    mime_type, size, classification_level,
                    uploaded_by, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            `).run(
                parentId,
                path.basename(req.file.originalname),
                req.file.filename,
                req.file.mimetype,
                req.file.size,
                level,
                userId,
                now,
                now
            );

            logAction(
                db, userId, 'UPLOAD', 'file',
                Number(result.lastInsertRowid),
                path.basename(req.file.originalname)
            );

            res.status(201).json({
                message: 'Файл загружен',
                id: Number(result.lastInsertRowid)
            });
        } catch (error) {
            if (req.file && fs.existsSync(req.file.path)) {
                fs.unlinkSync(req.file.path);
            }

            console.error(error);
            res.status(500).json({
                message: 'Ошибка загрузки файла'
            });
        }
    });

    // Скачивание файла
    router.get('/files/:id', (req, res) => {
        try {
            const fileId = Number(req.params.id);

            if (!Number.isInteger(fileId) || fileId <= 0) {
                return res.status(400).json({
                    message: 'Некорректный идентификатор файла'
                });
            }

            const access = checkFileAccess(
                db, req.user.userId, fileId
            );

            if (!access.allowed) {
                return res.status(
                    access.message === 'Файл не найден' ? 404 : 403
                ).json({
                    message: access.message
                });
            }

            const filePath = path.join(
                storagePath,
                access.file.stored_name
            );

            if (!fs.existsSync(filePath)) {
                return res.status(404).json({
                    message: 'Файл не найден в хранилище'
                });
            }

            res.download(filePath, access.file.original_name);
        } catch (error) {
            console.error(error);
            res.status(500).json({
                message: 'Ошибка скачивания файла'
            });
        }
    });

    // Замена файла
    router.put('/files/:id', (req, res, next) => {
        const fileId = Number(req.params.id);

        if (!Number.isInteger(fileId) || fileId <= 0) {
            return res.status(400).json({
                message: 'Некорректный идентификатор файла'
            });
        }

        const access = checkFileAccess(
            db, req.user.userId, fileId
        );

        if (!access.allowed) {
            return res.status(
                access.message === 'Файл не найден' ? 404 : 403
            ).json({
                message: access.message
            });
        }

        req.existingFile = access.file;
        next();
    }, upload.single('file'), (req, res) => {
        try {
            if (!req.file) {
                return res.status(400).json({
                    message: 'Выберите новый файл'
                });
            }

            const oldPath = path.join(
                storagePath,
                req.existingFile.stored_name
            );

            const now = Date.now();

            db.prepare(`
                UPDATE files
                SET original_name = ?,
                    stored_name = ?,
                    mime_type = ?,
                    size = ?,
                    updated_at = ?
                WHERE id = ?
            `).run(
                path.basename(req.file.originalname),
                req.file.filename,
                req.file.mimetype,
                req.file.size,
                now,
                req.existingFile.id
            );

            if (fs.existsSync(oldPath)) {
                fs.unlinkSync(oldPath);
            }

            logAction(
                db, req.user.userId, 'UPDATE', 'file',
                req.existingFile.id, 'Файл изменён'
            );

            res.json({
                message: 'Файл обновлён'
            });
        } catch (error) {
            if (req.file && fs.existsSync(req.file.path)) {
                fs.unlinkSync(req.file.path);
            }

            console.error(error);
            res.status(500).json({
                message: 'Ошибка обновления файла'
            });
        }
    });

    // Удаление файла
    router.delete('/files/:id', (req, res) => {
        try {
            const fileId = Number(req.params.id);

            if (!Number.isInteger(fileId) || fileId <= 0) {
                return res.status(400).json({
                    message: 'Некорректный идентификатор файла'
                });
            }

            const access = checkFileAccess(
                db, req.user.userId, fileId
            );

            if (!access.allowed) {
                return res.status(
                    access.message === 'Файл не найден' ? 404 : 403
                ).json({
                    message: access.message
                });
            }

            const filePath = path.join(
                storagePath,
                access.file.stored_name
            );

            if (fs.existsSync(filePath)) {
                fs.unlinkSync(filePath);
            }

            db.prepare('DELETE FROM files WHERE id = ?').run(fileId);

            logAction(
                db, req.user.userId, 'DELETE', 'file',
                fileId, access.file.original_name
            );

            res.json({
                message: 'Файл удалён'
            });
        } catch (error) {
            console.error(error);
            res.status(500).json({
                message: 'Ошибка удаления файла'
            });
        }
    });

    return router;
}

module.exports = { createStorageRoutes };
