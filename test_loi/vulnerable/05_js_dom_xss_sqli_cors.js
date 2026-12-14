/**
 * Kịch bản 05 (JavaScript / Node.js - Vulnerable):
 * SQL Injection + Command Injection + DOM XSS + eval() + CORS '*' + Open Redirect
 * Mức độ dự kiến: Critical (SQLi, CMDi), High (DOM XSS, eval), Medium (CORS, Open Redirect)
 */
const { exec } = require('child_process');

async function findUserByEmail(db, req, res) {
    const email = req.query.email;
    // Lỗ hổng Critical (A03:2021): Chèn biến vào câu lệnh SQL bằng template literal
    const rows = await db.query(`SELECT id, name, email FROM users WHERE email = '${email}'`);

    // Lỗ hổng Medium (A05:2021): Cấu hình CORS mở rộng cho mọi nguồn (*)
    res.setHeader('Access-Control-Allow-Origin', '*');
    return res.json(rows);
}

function runDiagnostics(req, res) {
    const host = req.query.host;
    // Lỗ hổng Critical (A03:2021): Gọi lệnh shell với dữ liệu người dùng chưa lọc
    exec('nslookup ' + host, (err, stdout) => {
        res.send(err ? err.message : stdout);
    });
}

function renderProfileBanner(userComment) {
    const el = document.getElementById('banner');
    // Lỗ hổng High (A03:2021): Gán trực tiếp HTML thô vào DOM gây DOM-based XSS
    el.innerHTML = '<p>' + userComment + '</p>';
}

function evaluateWidgetRule(ruleExpression) {
    // Lỗ hổng High (A03:2021): Thực thi biểu thức động bằng eval()
    return eval(ruleExpression);
}

function handleReturnRedirect(req, res) {
    // Lỗ hổng Medium (A01:2021): Chuyển hướng mở theo URL từ query string
    return res.redirect(req.query.next);
}

module.exports = {
    findUserByEmail,
    runDiagnostics,
    renderProfileBanner,
    evaluateWidgetRule,
    handleReturnRedirect,
};
