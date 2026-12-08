
function showAuthNotification(message, type = 'error') {
    const notification = document.getElementById('authNotification');

    notification.textContent = message;
    notification.className = 'notification ' + type;
}

document.getElementById('registerForm').addEventListener('submit', async function(event) {
    event.preventDefault();

    const login = document.getElementById('login').value;
    const password = document.getElementById('password').value;
    const password2 = document.getElementById('password2').value;

    if (password !== password2) {
        showAuthNotification('Пароли не совпадают!');
        return;
    }

    try {
        const response = await fetch('/register', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                login: login,
                password: password
            })
        });

        const result = await response.json();

        if (response.ok) {
            showAuthNotification(result.message || 'Регистрация прошла успешно', 'success');
            document.getElementById('registerForm').reset();
        } else {
            showAuthNotification(result.message || 'Не удалось зарегистрироваться');
        }
    } catch (error) {
        showAuthNotification('Не удалось подключиться к серверу');
        console.error(error);
    }
});
