// CRM SS Capital Prime — versão de TESTE standalone (Node puro, sem dependências)
// ATENÇÃO: ambiente de teste. Use SOMENTE dados inventados.
// Os dados ficam em data.json local; no Render gratuito o disco é efêmero,
// então os dados podem sumir em redeploy/restart. Não é o CRM oficial.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const DATA_FILE = path.join(__dirname, 'data.json');
const INDEX_FILE = path.join(__dirname, 'index.html');

function seed() {
  const now = new Date().toISOString();
  return {
    companyGoal: 5000000,
    users: [
      { id: 'u1', name: 'Flavio (Gestor Teste)', email: 'gestor@sscapitalprime.teste', password: 'gestor123', role: 'gestor', sellerId: null },
      { id: 'u2', name: 'Administrativo Teste', email: 'admin@sscapitalprime.teste', password: 'admin123', role: 'administrativo', sellerId: null },
      { id: 'u3', name: 'Vendedor Teste 1', email: 'vendedor@sscapitalprime.teste', password: 'vendedor123', role: 'vendedor', sellerId: 's1' },
    ],
    sellers: [
      { id: 's1', name: 'Vendedor Teste 1', team: 'Equipe Alpha', goal: 500000 },
      { id: 's2', name: 'Vendedora Teste 2', team: 'Equipe Alpha', goal: 800000 },
      { id: 's3', name: 'Vendedor Teste 3', team: 'Equipe Beta', goal: 800000 },
    ],
    leads: [
      { id: 'l1', name: 'Cliente Inventado Um', phone: '(94) 90000-0001', segment: 'Imóveis', credit: 300000, stage: 'Novo', source: 'Instagram', sellerId: 's1', createdAt: now },
      { id: 'l2', name: 'Cliente Inventada Dois', phone: '(94) 90000-0002', segment: 'Veículos', credit: 120000, stage: 'Em negociação', source: 'Indicação', sellerId: 's2', createdAt: now },
      { id: 'l3', name: 'Cliente Inventado Três', phone: '(94) 90000-0003', segment: 'Crédito Rural', credit: 450000, stage: 'Qualificado', source: 'Tráfego pago', sellerId: 's1', createdAt: now },
    ],
    sales: [
      { id: 'v1', leadId: null, clientName: 'Cliente Inventada A', segment: 'Imóveis', value: 600000, sellerId: 's2', status: 'aprovada', date: now, reviewReason: '' },
      { id: 'v2', leadId: null, clientName: 'Cliente Inventado B', segment: 'Veículos Pesados', value: 350000, sellerId: 's3', status: 'aprovada', date: now, reviewReason: '' },
      { id: 'v3', leadId: null, clientName: 'Cliente Inventado C', segment: 'Veículos', value: 90000, sellerId: 's1', status: 'aguardando', date: now, reviewReason: '' },
    ],
  };
}

let db;
try {
  db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  if (!db.users || !db.sellers) throw new Error('formato inválido');
} catch (_) {
  db = seed();
  save();
}
function save() {
  try { fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2)); } catch (e) { console.error('save:', e.message); }
}

const sessions = new Map(); // token -> userId (memória; some no restart, basta logar de novo)
const uid = (p) => p + crypto.randomBytes(6).toString('hex');

function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 1e6) req.destroy(); });
    req.on('end', () => { try { resolve(JSON.parse(data || '{}')); } catch (_) { resolve({}); } });
  });
}
function authUser(req) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : '';
  const userId = sessions.get(token);
  return db.users.find((u) => u.id === userId) || null;
}
function ranking() {
  const now = new Date();
  const approved = db.sales.filter((s) => {
    const d = new Date(s.date);
    return s.status === 'aprovada' && d.getMonth() === now.getMonth() && d.getFullYear() === now.getFullYear();
  });
  return db.sellers.map((seller) => {
    const mine = approved.filter((s) => s.sellerId === seller.id);
    return {
      sellerId: seller.id, name: seller.name, team: seller.team, goal: seller.goal,
      total: mine.reduce((a, s) => a + Number(s.value || 0), 0),
      sales: mine.length, cotas: mine.length, // cada contrato fechado = 1 cota
    };
  }).sort((a, b) => b.total - a.total);
}
function publicState(user) {
  const isSeller = user.role === 'vendedor';
  const leads = isSeller ? db.leads.filter((l) => l.sellerId === user.sellerId) : db.leads;
  const sales = isSeller ? db.sales.filter((s) => s.sellerId === user.sellerId) : db.sales;
  const rank = ranking();
  return {
    user: { id: user.id, name: user.name, email: user.email, role: user.role, sellerId: user.sellerId },
    companyGoal: db.companyGoal,
    monthTotal: rank.reduce((a, r) => a + r.total, 0),
    monthCotas: rank.reduce((a, r) => a + r.cotas, 0),
    sellers: db.sellers, leads, sales, ranking: rank,
    pendingCount: db.sales.filter((s) => s.status === 'aguardando').length,
  };
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;

  if (p === '/' || p === '/index.html') {
    try {
      const html = fs.readFileSync(INDEX_FILE, 'utf8');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      return res.end(html);
    } catch (_) { res.writeHead(500); return res.end('index.html não encontrado'); }
  }
  if (p === '/health') return send(res, 200, { ok: true, app: 'crm-ss-capital-prime-teste' });

  if (p === '/api/login' && req.method === 'POST') {
    const { email, password } = await readBody(req);
    const user = db.users.find((u) => u.email === String(email || '').trim().toLowerCase() && u.password === String(password || ''));
    if (!user) return send(res, 401, { error: 'E-mail ou senha incorretos.' });
    const token = crypto.randomBytes(24).toString('hex');
    sessions.set(token, user.id);
    return send(res, 200, { token, state: publicState(user) });
  }

  if (p.startsWith('/api/')) {
    const user = authUser(req);
    if (!user) return send(res, 401, { error: 'Sessão expirada. Faça login novamente.' });
    const body = ['POST', 'PATCH', 'PUT'].includes(req.method) ? await readBody(req) : {};

    if (p === '/api/state' && req.method === 'GET') return send(res, 200, publicState(user));
    if (p === '/api/logout' && req.method === 'POST') {
      sessions.delete((req.headers.authorization || '').slice(7));
      return send(res, 200, { ok: true });
    }

    if (p === '/api/leads' && req.method === 'POST') {
      if (!String(body.name || '').trim()) return send(res, 400, { error: 'Informe o nome do cliente.' });
      const sellerId = user.role === 'vendedor' ? user.sellerId : (body.sellerId || db.sellers[0].id);
      const lead = {
        id: uid('l'), name: String(body.name).trim(), phone: String(body.phone || '').trim(),
        segment: body.segment || 'Imóveis', credit: Number(body.credit) || 0,
        stage: body.stage || 'Novo', source: body.source || 'Captação própria',
        sellerId, createdAt: new Date().toISOString(),
      };
      db.leads.unshift(lead); save();
      return send(res, 201, { lead, state: publicState(user) });
    }
    const leadMatch = p.match(/^\/api\/leads\/([^/]+)$/);
    if (leadMatch && req.method === 'PATCH') {
      const lead = db.leads.find((l) => l.id === leadMatch[1]);
      if (!lead) return send(res, 404, { error: 'Lead não encontrado.' });
      if (user.role === 'vendedor' && lead.sellerId !== user.sellerId) return send(res, 403, { error: 'Sem permissão.' });
      if (body.stage) lead.stage = body.stage;
      save();
      return send(res, 200, { lead, state: publicState(user) });
    }

    if (p === '/api/sales' && req.method === 'POST') {
      const lead = db.leads.find((l) => l.id === body.leadId);
      if (!lead) return send(res, 400, { error: 'Selecione um lead para registrar a venda.' });
      if (user.role === 'vendedor' && lead.sellerId !== user.sellerId) return send(res, 403, { error: 'Sem permissão.' });
      const value = Number(body.value) || 0;
      if (value <= 0) return send(res, 400, { error: 'Informe o valor da venda.' });
      const sale = {
        id: uid('v'), leadId: lead.id, clientName: lead.name, segment: lead.segment,
        value, sellerId: lead.sellerId, status: 'aguardando',
        date: new Date().toISOString(), reviewReason: '',
      };
      db.sales.unshift(sale);
      lead.stage = 'Fechado (ganho)';
      save();
      return send(res, 201, { sale, state: publicState(user) });
    }
    const reviewMatch = p.match(/^\/api\/sales\/([^/]+)\/review$/);
    if (reviewMatch && req.method === 'POST') {
      if (!['gestor', 'administrativo'].includes(user.role)) return send(res, 403, { error: 'Só gestor/administrativo confere vendas.' });
      const sale = db.sales.find((s) => s.id === reviewMatch[1]);
      if (!sale) return send(res, 404, { error: 'Venda não encontrada.' });
      if (body.action === 'aprovar') { sale.status = 'aprovada'; sale.reviewReason = ''; }
      else if (body.action === 'devolver') { sale.status = 'devolvida'; sale.reviewReason = String(body.reason || 'Corrigir e reenviar.'); }
      else return send(res, 400, { error: 'Ação inválida.' });
      save();
      return send(res, 200, { sale, state: publicState(user) });
    }
    const resubmitMatch = p.match(/^\/api\/sales\/([^/]+)\/resubmit$/);
    if (resubmitMatch && req.method === 'POST') {
      const sale = db.sales.find((s) => s.id === resubmitMatch[1]);
      if (!sale) return send(res, 404, { error: 'Venda não encontrada.' });
      if (user.role === 'vendedor' && sale.sellerId !== user.sellerId) return send(res, 403, { error: 'Sem permissão.' });
      sale.status = 'aguardando'; sale.reviewReason = '';
      save();
      return send(res, 200, { sale, state: publicState(user) });
    }

    if (p === '/api/sellers' && req.method === 'POST') {
      if (user.role !== 'gestor') return send(res, 403, { error: 'Só o gestor cadastra vendedores.' });
      if (!String(body.name || '').trim()) return send(res, 400, { error: 'Informe o nome.' });
      const seller = { id: uid('s'), name: String(body.name).trim(), team: body.team || 'Sem equipe', goal: Number(body.goal) || 0 };
      db.sellers.push(seller); save();
      return send(res, 201, { seller, state: publicState(user) });
    }
    const sellerMatch = p.match(/^\/api\/sellers\/([^/]+)$/);
    if (sellerMatch && req.method === 'PATCH') {
      if (user.role !== 'gestor') return send(res, 403, { error: 'Só o gestor altera metas.' });
      const seller = db.sellers.find((s) => s.id === sellerMatch[1]);
      if (!seller) return send(res, 404, { error: 'Vendedor não encontrado.' });
      if (body.goal !== undefined) seller.goal = Number(body.goal) || 0;
      if (body.team) seller.team = body.team;
      save();
      return send(res, 200, { seller, state: publicState(user) });
    }
    if (p === '/api/settings' && req.method === 'PATCH') {
      if (user.role !== 'gestor') return send(res, 403, { error: 'Só o gestor altera a meta da empresa.' });
      if (body.companyGoal !== undefined) db.companyGoal = Number(body.companyGoal) || db.companyGoal;
      save();
      return send(res, 200, { state: publicState(user) });
    }
    return send(res, 404, { error: 'Rota não encontrada.' });
  }

  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Não encontrado');
});

server.listen(PORT, '0.0.0.0', () => {
  console.log('CRM SS Capital Prime (TESTE) ouvindo na porta ' + PORT);
});
