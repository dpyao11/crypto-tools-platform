const express = require('express');
const { Pool } = require('pg');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const cors = require('cors');
const axios = require('axios');

const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

const JWT_SECRET = process.env.JWT_SECRET || 'change-me-in-production';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'szyzs233..';
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
app.use(express.static('public'));

// 初始化数据库
async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS card_keys (
      id SERIAL PRIMARY KEY,
      key VARCHAR(20) UNIQUE NOT NULL,
      status VARCHAR(20) DEFAULT 'active',
      created_at TIMESTAMP DEFAULT NOW()
    );
    
    CREATE TABLE IF NOT EXISTS sessions (
      id SERIAL PRIMARY KEY,
      card_key VARCHAR(20) NOT NULL,
      session_token VARCHAR(100) UNIQUE NOT NULL,
      device_info TEXT,
      ip_address VARCHAR(50),
      last_active TIMESTAMP DEFAULT NOW(),
      created_at TIMESTAMP DEFAULT NOW()
    );
    
    CREATE TABLE IF NOT EXISTS tokens (
      address VARCHAR(50) PRIMARY KEY,
      name VARCHAR(100),
      symbol VARCHAR(20),
      created_at TIMESTAMP DEFAULT NOW()
    );
    
    CREATE TABLE IF NOT EXISTS holders (
      id SERIAL PRIMARY KEY,
      token_address VARCHAR(50),
      holder_address VARCHAR(50),
      balance TEXT,
      created_at TIMESTAMP DEFAULT NOW(),
      UNIQUE(token_address, holder_address)
    );
  `);
}

// 中间件：验证用户 token
const authMiddleware = async (req, res, next) => {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: '未登录' });
  
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const result = await pool.query(
      'SELECT * FROM sessions WHERE session_token = $1',
      [token]
    );
    
    if (result.rows.length === 0) {
      return res.status(401).json({ error: 'Session 无效' });
    }
    
    await pool.query(
      'UPDATE sessions SET last_active = NOW() WHERE session_token = $1',
      [token]
    );
    
    req.user = decoded;
    next();
  } catch (err) {
    res.status(401).json({ error: 'Token 无效' });
  }
};

// 中间件：验证管理员 token
const adminMiddleware = (req, res, next) => {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: '未登录' });
  
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    if (decoded.role !== 'admin') {
      return res.status(403).json({ error: '无权限' });
    }
    next();
  } catch (err) {
    res.status(401).json({ error: 'Token 无效' });
  }
};

// 生成卡密
function generateKey() {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  const parts = [];
  for (let i = 0; i < 3; i++) {
    let part = '';
    for (let j = 0; j < 4; j++) {
      part += chars[Math.floor(Math.random() * chars.length)];
    }
    parts.push(part);
  }
  return parts.join('-');
}

// ===== 认证 API =====

// 卡密登录
app.post('/api/auth/login', async (req, res) => {
  try {
    const { cardKey, deviceInfo } = req.body;
    
    const keyResult = await pool.query(
      'SELECT * FROM card_keys WHERE key = $1 AND status = $2',
      [cardKey, 'active']
    );
    
    if (keyResult.rows.length === 0) {
      return res.status(401).json({ error: '卡密无效或已禁用' });
    }
    
    // 检查在线设备数
    const sessionsResult = await pool.query(
      'SELECT * FROM sessions WHERE card_key = $1 ORDER BY created_at ASC',
      [cardKey]
    );
    
    // 超过3个，删除最早的
    if (sessionsResult.rows.length >= 3) {
      const toDelete = sessionsResult.rows.slice(0, sessionsResult.rows.length - 2);
      for (const session of toDelete) {
        await pool.query('DELETE FROM sessions WHERE id = $1', [session.id]);
      }
    }
    
    // 创建新 session
    const token = jwt.sign({ cardKey }, JWT_SECRET, { expiresIn: '30d' });
    await pool.query(
      'INSERT INTO sessions (card_key, session_token, device_info, ip_address) VALUES ($1, $2, $3, $4)',
      [cardKey, token, deviceInfo, req.ip]
    );
    
    res.json({ token });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 验证 token
app.post('/api/auth/verify', authMiddleware, (req, res) => {
  res.json({ valid: true });
});

// 登出
app.post('/api/auth/logout', authMiddleware, async (req, res) => {
  const token = req.headers.authorization?.replace('Bearer ', '');
  await pool.query('DELETE FROM sessions WHERE session_token = $1', [token]);
  res.json({ success: true });
});

// ===== 管理后台 API =====

// 管理员登录
app.post('/api/admin/login', async (req, res) => {
  try {
    const { password } = req.body;
    
    if (password !== ADMIN_PASSWORD) {
      return res.status(401).json({ error: '密码错误' });
    }
    
    const token = jwt.sign({ role: 'admin' }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 生成卡密
app.post('/api/admin/keys/generate', adminMiddleware, async (req, res) => {
  try {
    const { count = 1 } = req.body;
    const keys = [];
    
    for (let i = 0; i < count; i++) {
      const key = generateKey();
      await pool.query('INSERT INTO card_keys (key) VALUES ($1)', [key]);
      keys.push(key);
    }
    
    res.json({ keys });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 查看所有卡密
app.get('/api/admin/keys', adminMiddleware, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT 
        k.key, 
        k.status, 
        k.created_at,
        COUNT(s.id) as online_devices
      FROM card_keys k
      LEFT JOIN sessions s ON k.key = s.card_key
      GROUP BY k.key, k.status, k.created_at
      ORDER BY k.created_at DESC
    `);
    res.json({ keys: result.rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 禁用卡密
app.put('/api/admin/keys/:key/disable', adminMiddleware, async (req, res) => {
  try {
    await pool.query('UPDATE card_keys SET status = $1 WHERE key = $2', ['disabled', req.params.key]);
    await pool.query('DELETE FROM sessions WHERE card_key = $1', [req.params.key]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 删除卡密
app.delete('/api/admin/keys/:key', adminMiddleware, async (req, res) => {
  try {
    await pool.query('DELETE FROM sessions WHERE card_key = $1', [req.params.key]);
    await pool.query('DELETE FROM card_keys WHERE key = $1', [req.params.key]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 查看所有会话
app.get('/api/admin/sessions', adminMiddleware, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT * FROM sessions ORDER BY last_active DESC
    `);
    res.json({ sessions: result.rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ===== BSC 工具 API（需要登录）=====

// BSC 爬虫逻辑（从原代码复制）
const BSCSCAN_BASE = 'https://bscscan.com/token/generic-tokenholders2';
const HTTP_HEADERS = {
  'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36',
  Accept: 'application/json, text/plain, */*',
  Referer: 'https://bscscan.com/'
};

const delay = (ms) => new Promise(resolve => setTimeout(resolve, ms));

async function requestWithRetry(fn, retries = 3) {
  for (let i = 0; i < retries; i++) {
    try {
      return await fn();
    } catch (err) {
      if (i === retries - 1) throw err;
      await delay(700 * (i + 1));
    }
  }
}

function parseHoldersFromHtml(html) {
  const holders = [];
  const rowRegex = /<tr[^>]*>([\s\S]*?)<\/tr>/gi;
  let rowMatch;

  while ((rowMatch = rowRegex.exec(html)) !== null) {
    const row = rowMatch[1];
    const addressMatch = row.match(/\?a=(0x[a-fA-F0-9]{40})|data-highlight-target="(0x[a-fA-F0-9]{40})"/);
    if (!addressMatch) continue;
    
    const address = addressMatch[1] || addressMatch[2];
    if (!address) continue;

    const cols = [...row.matchAll(/<td[^>]*>([\s\S]*?)<\/td>/gi)].map(m => m[1].replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim());
    if (cols.length < 3) continue;

    const qtyMatch = cols[2].match(/title='([^']+)'/);
    const quantity = qtyMatch ? qtyMatch[1].replace(/,/g, '').trim() : cols[2].replace(/,/g, '').trim();

    holders.push({
      TokenHolderAddress: address,
      TokenHolderQuantity: quantity
    });
  }

  return holders;
}

function parseTotalPages(html) {
  const m = html.match(/Page\s+\d+\s+of\s+(\d+)/i);
  if (!m) return 1;
  const total = parseInt(m[1], 10);
  return isFinite(total) && total > 0 ? total : 1;
}

async function fetchHoldersByScraping(tokenAddress) {
  const holderMap = new Map();
  const pageSize = 50;

  const fetchPage = async (page) => {
    const response = await requestWithRetry(() =>
      axios.get(BSCSCAN_BASE, {
        params: { m: 'normal', a: tokenAddress, p: page, s: 100, sid: '' },
        timeout: 15000,
        headers: HTTP_HEADERS
      })
    );
    return response.data;
  };

  const firstHtml = await fetchPage(1);
  const firstPageHolders = parseHoldersFromHtml(firstHtml);
  firstPageHolders.forEach(h => holderMap.set(h.TokenHolderAddress.toLowerCase(), h));

  const totalPages = parseTotalPages(firstHtml);
  const maxPages = Math.min(totalPages, 500);

  for (let page = 2; page <= maxPages; page++) {
    await delay(350);
    const html = await fetchPage(page);
    const holders = parseHoldersFromHtml(html);
    if (holders.length === 0) break;

    holders.forEach(h => holderMap.set(h.TokenHolderAddress.toLowerCase(), h));
    
    if (holders.length < pageSize) break;
  }

  return Array.from(holderMap.values());
}

// 获取持有人
app.post('/api/holders', authMiddleware, async (req, res) => {
  try {
    const { tokenAddress } = req.body;
    const holders = await fetchHoldersByScraping(tokenAddress);
    res.json({ success: true, holders });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// 保存持有人
app.post('/api/save-holders', authMiddleware, async (req, res) => {
  try {
    const { tokenAddress, tokenName, tokenSymbol, holders } = req.body;
    
    await pool.query(
      'INSERT INTO tokens (address, name, symbol) VALUES ($1, $2, $3) ON CONFLICT (address) DO UPDATE SET name = $2, symbol = $3',
      [tokenAddress, tokenName, tokenSymbol]
    );
    
    for (const holder of holders) {
      await pool.query(
        'INSERT INTO holders (token_address, holder_address, balance) VALUES ($1, $2, $3) ON CONFLICT (token_address, holder_address) DO UPDATE SET balance = $3',
        [tokenAddress, holder.TokenHolderAddress, holder.TokenHolderQuantity]
      );
    }
    
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// 查看已保存代币
app.get('/api/tokens', authMiddleware, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM tokens ORDER BY created_at DESC');
    res.json({ success: true, tokens: result.rows });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// 共同持有人
app.post('/api/common-holders', authMiddleware, async (req, res) => {
  try {
    const { tokenAddresses } = req.body;
    
    if (tokenAddresses.length < 2) {
      return res.json({ success: false, error: '至少需要2个代币地址' });
    }
    
    const placeholders = tokenAddresses.map((_, i) => `$${i + 1}`).join(',');
    const result = await pool.query(`
      SELECT holder_address, COUNT(*) as token_count
      FROM holders
      WHERE token_address IN (${placeholders})
      GROUP BY holder_address
      HAVING COUNT(*) = $${tokenAddresses.length + 1}
    `, [...tokenAddresses, tokenAddresses.length]);
    
    res.json({ success: true, holders: result.rows });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// 启动服务器
initDB().then(() => {
  app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
  });
}).catch(err => {
  console.error('Failed to initialize database:', err);
  process.exit(1);
});
