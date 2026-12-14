/**
 * Kịch bản 05 (JavaScript / Node.js - Fixed):
 * Đã khắc phục SQLi, Command Injection, DOM XSS, eval(), CORS '*' và Open Redirect.
 */
const { execFile } = require('child_process');

const ALLOWED_REDIRECTS = new Set(['/dashboard', '/profile', '/orders']);

async function findUserByEmailFixed(db, req, res) {
    const email = String(req.query.email || '').trim();
    // Đã vá Critical (SQLi): Dùng Parameterized Query (?)
    const rows = await db.execute('SELECT id, name, email FROM users WHERE email = ?', [email]);

    // Đã vá Medium (CORS): Giới hạn nguồn tin cậy cụ thể thay vì '*'
    res.setHeader('Access-Control-Allow-Origin', 'https://app.example.com');
    return res.json(rows);
}

function runDiagnosticsFixed(req, res) {
    const host = String(req.query.host || '').trim();
    if (!/^[a-zA-Z0-9.-]{1,64}$/.test(host)) {
        return res.status(400).send('Invalid hostname');
    }
    // Đã vá Critical (CMDi): Dùng execFile với mảng đối số cố định, không gọi shell
    execFile('nslookup', [host], { shell: false }, (err, stdout) => {
        res.send(err ? 'Lookup failed' : stdout);
    });
}

function renderProfileBannerFixed(userComment) {
    const el = document.getElementById('banner');
    // Đã vá High (DOM XSS): Dùng textContent thay cho innerHTML
    const p = document.createElement('p');
    p.textContent = String(userComment || '');
    el.replaceChildren(p);
}

function evaluateWidgetRuleFixed(jsonConfig) {
    // Đã vá High (eval Code Injection): Phân tích JSON dữ liệu thay vì chạy eval()
    return JSON.parse(jsonConfig);
}

function handleReturnRedirectFixed(req, res) {
    // Đã vá Medium (Open Redirect): Chỉ cho phép đường dẫn trong whitelist nội bộ
    const requested = String(req.query.next || '/dashboard');
    const safeTarget = ALLOWED_REDIRECTS.has(requested) ? requested : '/dashboard';
    return res.redirect(safeTarget);
}

module.exports = {
    findUserByEmailFixed,
    runDiagnosticsFixed,
    renderProfileBannerFixed,
    evaluateWidgetRuleFixed,
    handleReturnRedirectFixed,
};
