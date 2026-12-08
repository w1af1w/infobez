
let refreshPromise = null;
let tokenTimer = null;
let currentDirectoryId = null;
let currentUser = null;

async function refreshAccessToken() {
    if (!refreshPromise) {
        refreshPromise = (async () => {
            const response = await fetch('/refresh', {
                method: 'POST',
                credentials: 'include'
            });

            if (!response.ok) {
                return null;
            }

            const data = await response.json();
            setAccessToken(data.accessToken);

            return data.accessToken;
        })().finally(() => {
            refreshPromise = null;
        });
    }

    return refreshPromise;
}

async function fetchWithAuth(url, options = {}) {
    let token = getAccessToken();

    if (!token) {
        token = await refreshAccessToken();

        if (!token) {
            handleSessionExpired();
            return null;
        }
    }

    options.headers = {
        ...options.headers,
        Authorization: `Bearer ${token}`
    };

    let response = await fetch(url, options);

    if (response.status === 401) {
        token = await refreshAccessToken();

        if (!token) {
            handleSessionExpired();
            return null;
        }

        options.headers = {
            ...options.headers,
            Authorization: `Bearer ${token}`
        };

        response = await fetch(url, options);
    }

    if (response.status === 401) {
        handleSessionExpired();
        return null;
    }

    return response;
}

function handleSessionExpired() {
    clearAccessToken();

    if (tokenTimer) {
        clearInterval(tokenTimer);
        tokenTimer = null;
    }

    showNotification('Сессия истекла. Выполняется переход на страницу входа.', 'warning');

    setTimeout(() => {
        window.location.href = '/index.html';
    }, 2000);
}
async function loadProfile() {
    const response = await fetchWithAuth('/profile');

    if (!response) return;

    if (!response.ok) {
        handleSessionExpired();
        return;
    }

    const data = await response.json();

    currentUser = data;

    document.getElementById('userLogin').textContent = data.login;
    document.getElementById('loading').style.display = 'none';
    document.getElementById('profileData').style.display = 'block';

    document.getElementById('storageSection').style.display = 'block';

    await loadStorage();

    if (data.isAdmin) {
        document.getElementById('adminSection').style.display = 'block';
        await loadAdminUsers();
    }
}

// Работа с файловым хранилищем

function showStorageMessage(message, isError = false) {
    showNotification(message, isError ? 'error' : 'success');
}
let notificationTimer = null;

function showNotification(message, type = 'success') {
    const notification = document.getElementById('notification');

    if (!notification) return;

    clearTimeout(notificationTimer);

    notification.textContent = message;
    notification.className = 'notification ' + type;

    notificationTimer = setTimeout(() => {
        notification.className = 'notification';
        notification.textContent = '';
    }, 4000);
}

function getClassificationName(level) {
    const names = [
        'Общий доступ',
        'Для сотрудников',
        'Конфиденциально',
        'Секретно'
    ];

    return names[Number(level)] || 'Неизвестный уровень';
}

function createClassificationSelect(selectId, selectedLevel = 0) {
    const select = document.getElementById(selectId);
    select.innerHTML = '';

    for (let level = 0; level <= 3; level++) {
        const option = document.createElement('option');
        option.value = level;
        option.textContent = `${getClassificationName(level)} (${level})`;

        if (currentUser && level > Number(currentUser.clearanceLevel)) {
            option.disabled = true;
        }

        if (level === Number(selectedLevel)) {
            option.selected = true;
        }

        select.appendChild(option);
    }
}

async function loadStorage() {
    const url = currentDirectoryId === null
        ? '/api/storage'
        : `/api/storage?parentId=${encodeURIComponent(currentDirectoryId)}`;

    const response = await fetchWithAuth(url);

    if (!response) return;

    if (!response.ok) {
        const data = await response.json();
        showStorageMessage(data.message || 'Не удалось загрузить хранилище', true);
        return;
    }

    const data = await response.json();

    renderDirectories(data.directories || []);
    renderFiles(data.files || []);

    document.getElementById('currentPath').textContent =
        currentDirectoryId === null ? 'Корневая папка' : 'Вложенная папка';

    document.getElementById('backDirectoryBtn').style.display =
        currentDirectoryId === null ? 'none' : 'block';

    createClassificationSelect('folderClassification');
    createClassificationSelect('fileClassification');

    showStorageMessage('');
}

function renderDirectories(directories) {
    const container = document.getElementById('directoriesList');
    container.replaceChildren();

    if (directories.length === 0) {
        container.textContent = 'Папок нет';
        return;
    }

    directories.forEach(directory => {
        const item = document.createElement('div');
        item.style.margin = '10px 0';
        item.style.padding = '10px';
        item.style.border = '1px solid #ddd';
        item.style.borderRadius = '7px';

        const name = document.createElement('strong');
        name.textContent = `📁 ${directory.name}`;

        const level = document.createElement('p');
        level.textContent =
            `Уровень доступа: ${getClassificationName(directory.classification_level)} (${directory.classification_level})`;

        const openButton = document.createElement('button');
        openButton.textContent = 'Открыть';
        openButton.addEventListener('click', () => {
            currentDirectoryId = directory.id;
            loadStorage();
        });

        item.append(name, level, openButton);
        container.appendChild(item);
    });
}

function renderFiles(files) {
    const container = document.getElementById('filesList');
    container.replaceChildren();

    if (files.length === 0) {
        container.textContent = 'Файлов нет';
        return;
    }

    files.forEach(file => {
        const item = document.createElement('div');
        item.style.margin = '10px 0';
        item.style.padding = '10px';
        item.style.border = '1px solid #ddd';
        item.style.borderRadius = '7px';

        const name = document.createElement('strong');
        name.textContent = file.original_name;

        const level = document.createElement('p');
        level.textContent =
            `Уровень доступа: ${getClassificationName(file.classification_level)} (${file.classification_level})`;

        const downloadButton = document.createElement('button');
        downloadButton.textContent = 'Скачать';
        downloadButton.addEventListener('click', () => downloadFile(file));

        const replaceInput = document.createElement('input');
        replaceInput.type = 'file';
        replaceInput.style.marginTop = '10px';

        const replaceButton = document.createElement('button');
        replaceButton.textContent = 'Заменить файл';
        replaceButton.addEventListener('click', () => {
    		if (replaceInput.files.length === 0) {
        	showNotification('Сначала выберите файл для замены', 'warning');
        	return;
    	}

    	replaceFile(file.id, replaceInput.files[0]);
	});

        const deleteButton = document.createElement('button');
        deleteButton.textContent = 'Удалить';
        deleteButton.style.marginTop = '8px';
        deleteButton.addEventListener('click', () => deleteFile(file.id));

        item.append(
            name,
            level,
            downloadButton,
            replaceInput,
            replaceButton,
            deleteButton
        );

        container.appendChild(item);
    });
}

document.getElementById('createDirectoryForm').addEventListener('submit', async event => {
    event.preventDefault();

    const name = document.getElementById('folderName').value.trim();
    const classificationLevel =
        Number(document.getElementById('folderClassification').value);

    if (!name) {
        showStorageMessage('Введите название папки', true);
        return;
    }

    const response = await fetchWithAuth('/api/storage/directories', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({
            name,
            parentId: currentDirectoryId,
            classificationLevel
        })
    });

    if (!response) return;

    const data = await response.json();

    if (!response.ok) {
        showStorageMessage(data.message || 'Не удалось создать папку', true);
        return;
    }

    document.getElementById('folderName').value = '';
    showStorageMessage('Папка успешно создана');
    await loadStorage();
});

document.getElementById('uploadFileForm').addEventListener('submit', async event => {
    event.preventDefault();

    const fileInput = document.getElementById('fileInput');

    if (fileInput.files.length === 0) {
        showStorageMessage('Выберите файл', true);
        return;
    }

    const formData = new FormData();
    formData.append('file', fileInput.files[0]);
    formData.append(
        'classificationLevel',
        document.getElementById('fileClassification').value
    );

    if (currentDirectoryId !== null) {
        formData.append('directoryId', currentDirectoryId);
    }

    const response = await fetchWithAuth('/api/storage/files', {
        method: 'POST',
        body: formData
    });

    if (!response) return;

    const data = await response.json();

    if (!response.ok) {
        showStorageMessage(data.message || 'Не удалось загрузить файл', true);
        return;
    }

    fileInput.value = '';
    showStorageMessage('Файл успешно загружен');
    await loadStorage();
});

async function downloadFile(file) {
    const response = await fetchWithAuth(`/api/storage/files/${file.id}`);

    if (!response) return;

    if (!response.ok) {
        const data = await response.json();
        showStorageMessage(data.message || 'Не удалось скачать файл', true);
        return;
    }

    const blob = await response.blob();
    const url = URL.createObjectURL(blob);

    const link = document.createElement('a');
    link.href = url;
    link.download = file.original_name;
    document.body.appendChild(link);
    link.click();
    link.remove();

    URL.revokeObjectURL(url);
}

async function replaceFile(fileId, selectedFile) {
    const formData = new FormData();
    formData.append('file', selectedFile);

    const response = await fetchWithAuth(`/api/storage/files/${fileId}`, {
        method: 'PUT',
        body: formData
    });

    if (!response) return;

    const data = await response.json();

    if (!response.ok) {
        showStorageMessage(data.message || 'Не удалось заменить файл', true);
        return;
    }

    showStorageMessage('Файл успешно заменён');
    await loadStorage();
}

let fileIdToDelete = null;

function deleteFile(fileId) {
    fileIdToDelete = fileId;

    document.getElementById('confirmDialog').style.display = 'block';
    document.getElementById('confirmText').textContent =
        'Вы действительно хотите удалить этот файл?';
}

async function confirmDeleteFile() {
    if (fileIdToDelete === null) return;

    const fileId = fileIdToDelete;
    fileIdToDelete = null;

    document.getElementById('confirmDialog').style.display = 'none';

    const response = await fetchWithAuth(`/api/storage/files/${fileId}`, {
        method: 'DELETE'
    });

    if (!response) return;

    const data = await response.json();

    if (!response.ok) {
        showStorageMessage(data.message || 'Не удалось удалить файл', true);
        return;
    }

    showStorageMessage('Файл удалён');
    await loadStorage();
}
document.getElementById('confirmYes').addEventListener('click', confirmDeleteFile);

document.getElementById('confirmNo').addEventListener('click', () => {
    fileIdToDelete = null;
    document.getElementById('confirmDialog').style.display = 'none';
});

document.getElementById('backDirectoryBtn').addEventListener('click', () => {
    currentDirectoryId = null;
    loadStorage();
});

// Панель администратора

function showAdminMessage(message, isError = false) {
    showNotification(message, isError ? 'error' : 'success');
}

async function loadAdminUsers() {
    const response = await fetchWithAuth('/api/admin/users');

    if (!response) return;

    if (!response.ok) {
        const data = await response.json();
        showAdminMessage(data.message || 'Не удалось загрузить пользователей', true);
        return;
    }

    const data = await response.json();
    renderAdminUsers(data.users || []);
}

function renderAdminUsers(users) {
    const container = document.getElementById('adminUsersList');
    container.replaceChildren();

    if (users.length === 0) {
        container.textContent = 'Пользователей нет';
        return;
    }

    users.forEach(user => {
        const item = document.createElement('div');
        item.style.margin = '10px 0';
        item.style.padding = '10px';
        item.style.border = '1px solid #ddd';
        item.style.borderRadius = '7px';

        const login = document.createElement('strong');
        login.textContent = user.login;

        const role = document.createElement('p');
        role.textContent = Number(user.is_admin) === 1
            ? 'Администратор'
            : 'Обычный пользователь';

        const levelLabel = document.createElement('p');
        levelLabel.textContent = `Текущий уровень допуска: ${user.clearance_level}`;

        const select = document.createElement('select');

        for (let level = 0; level <= 3; level++) {
            const option = document.createElement('option');
            option.value = level;
            option.textContent = `${getClassificationName(level)} (${level})`;

            if (level === Number(user.clearance_level)) {
                option.selected = true;
            }

            select.appendChild(option);
        }

        const saveButton = document.createElement('button');
        saveButton.textContent = 'Изменить уровень';

        if (Number(user.id) === Number(currentUser.id)) {
            select.disabled = true;
            saveButton.disabled = true;
            saveButton.textContent = 'Это ваш аккаунт';
        } else {
            saveButton.addEventListener('click', () => {
                changeUserClearance(user.id, Number(select.value));
            });
        }

        item.append(login, role, levelLabel, select, saveButton);
        container.appendChild(item);
    });
}

async function changeUserClearance(userId, clearanceLevel) {
    const response = await fetchWithAuth(
        `/api/admin/users/${userId}/clearance`,
        {
            method: 'PATCH',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ clearanceLevel })
        }
    );

    if (!response) return;

    const data = await response.json();

    if (!response.ok) {
        showAdminMessage(data.message || 'Не удалось изменить уровень допуска', true);
        return;
    }

    showAdminMessage('Уровень допуска успешно изменён');
    await loadAdminUsers();
}

// Выход из аккаунта

document.getElementById('logoutBtn').addEventListener('click', async () => {
    try {
        await fetch('/logout', {
            method: 'POST',
            credentials: 'include',
            headers: {
                Authorization: `Bearer ${getAccessToken()}`
            }
        });
    } catch (error) {
        console.error('Ошибка при выходе:', error);
    } finally {
        clearAccessToken();

        if (tokenTimer) {
            clearInterval(tokenTimer);
        }

        window.location.href = '/index.html';
    }
});

document.getElementById('activityBtn').addEventListener('click', async () => {
    const response = await fetchWithAuth('/profile');

    if (response && response.ok) {
        console.log('Активность зафиксирована');
    }
});

function startTokenTimer() {
    if (tokenTimer) {
        clearInterval(tokenTimer);
    }

    tokenTimer = setInterval(async () => {
        const token = getAccessToken();

        if (!token) {
            clearInterval(tokenTimer);
            tokenTimer = null;
            return;
        }

        try {
            const payload = JSON.parse(
                atob(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))
            );

            const remaining = payload.exp - Math.floor(Date.now() / 1000);

            if (remaining <= 0) {
                clearInterval(tokenTimer);
                tokenTimer = null;

                const newToken = await refreshAccessToken();

                if (!newToken) {
                    handleSessionExpired();
                    return;
                }

                startTokenTimer();
            }
        } catch (error) {
            console.error('Ошибка обновления токена:', error);
            handleSessionExpired();
        }
    }, 1000);
}

loadProfile().then(() => {
    if (getAccessToken()) {
        startTokenTimer();
    }
});
