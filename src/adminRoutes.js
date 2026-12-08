
const express = require('express');
const { getUser, logAction } = require('./accessControl');

function createAdminRoutes(db, authenticateToken) {
    const router = express.Router();

    router.use(authenticateToken);

    function requireAdmin(req, res, next) {
        const user = getUser(db, req.user.userId);

        if (!user || Number(user.is_admin) !== 1) {
            return res.status(403).json({
                message: 'Доступ разрешён только администратору'
            });
        }

        req.admin = user;
        next();
    }

    router.use(requireAdmin);

    // Получение списка пользователей
    router.get('/users', (req, res) => {
        try {
            const users = db.prepare(`
                SELECT id, login, clearance_level, is_admin
                FROM users
                ORDER BY login
            `).all();

            res.json({ users });
        } catch (error) {
            console.error(error);
            res.status(500).json({
                message: 'Ошибка получения списка пользователей'
            });
        }
    });

    // Назначение уровня допуска пользователю
    router.patch('/users/:id/clearance', (req, res) => {
        try {
            const userId = Number(req.params.id);
            const level = Number(req.body.clearanceLevel);

            if (!Number.isInteger(userId) || userId <= 0) {
                return res.status(400).json({
                    message: 'Некорректный идентификатор пользователя'
                });
            }

            if (!Number.isInteger(level) || level < 0 || level > 3) {
                return res.status(400).json({
                    message: 'Уровень допуска должен быть от 0 до 3'
                });
            }

            if (userId === req.admin.id) {
                return res.status(400).json({
                    message: 'Нельзя изменить собственный уровень допуска'
                });
            }

            const targetUser = getUser(db, userId);

            if (!targetUser) {
                return res.status(404).json({
                    message: 'Пользователь не найден'
                });
            }

            const oldLevel = targetUser.clearance_level;

            db.prepare(`
                UPDATE users
                SET clearance_level = ?
                WHERE id = ?
            `).run(level, userId);

            logAction(
                db,
                req.admin.id,
                'CHANGE_CLEARANCE',
                'user',
                userId,
                `Уровень допуска изменён с ${oldLevel} на ${level}`
            );

            res.json({
                message: 'Уровень допуска успешно изменён',
                userId,
                clearanceLevel: level
            });
        } catch (error) {
            console.error(error);
            res.status(500).json({
                message: 'Ошибка изменения уровня допуска'
            });
        }
    });

    return router;
}

module.exports = { createAdminRoutes };
