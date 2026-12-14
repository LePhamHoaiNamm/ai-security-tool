/**
 * Kịch bản 13 (JavaScript / Node.js - Safe / False-Positive Trap):
 * Dùng parameterized query, textContent, execFile với allowlist và chứa bẫy trong comment.
 * Kỳ vọng: 0 lỗ hổng (An toàn tuyệt đối).
 */
const { execFile } = require('child_process');

// Bẫy comment (KHÔNG được cảnh báo):
// el.innerHTML = userComment;
// eval(ruleExpression);
/* db.query(`SELECT * FROM users WHERE email = '${email}'`); */

async function findUserSafe(db, req, res) {
    const email = String(req.query.email || '').trim();
    const [rows] = await db.execute('SELECT id, name, email FROM users WHERE email = ?', [email]);
    res.setHeader('Access-Control-Allow-Origin', 'https://app.example.com');
    return res.json(rows);
}

function renderBannerSafe(userComment) {
    const el = document.getElementById('banner');
    el.textContent = String(userComment || '');
}

function pingSafeHost(callback) {
    execFile('ping', ['-c', '1', '127.0.0.1'], callback);
}

function parseJsonSafe(rawText) {
    return JSON.parse(rawText);
}

module.exports = { findUserSafe, renderBannerSafe, pingSafeHost, parseJsonSafe };
