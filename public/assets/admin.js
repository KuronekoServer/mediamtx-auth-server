document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('[data-confirm]').forEach((element) => {
        element.addEventListener('click', (event) => {
            const message = element.getAttribute('data-confirm') || '本当に実行しますか？';
            if (!window.confirm(message)) {
                event.preventDefault();
            }
        });
    });
});
