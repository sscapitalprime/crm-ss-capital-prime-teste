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
const ADMINISTRATORS = ['Promove Consórcio', 'Administradora Teste B', 'Administradora Teste C'];
const STAGES = ['Novo', 'Qualificado', 'Em negociação', 'Proposta enviada', 'Fechado (ganho)', 'Perdido'];
const CLOSED_STAGES = ['Fechado (ganho)', 'Perdido'];

// ---------- datas (fuso America/Sao_Paulo, para "hoje"/mês baterem com o Brasil) ----------
const pad = (n) => String(n).padStart(2, '0');
function spParts(date) {
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'America/Sao_Paulo', year: 'numeric', month: '2-digit', day: '2-digit',
  }).formatToParts(date || new Date());
  const o = {};
  parts.forEach((p) => { o[p.type] = Number(p.value); });
  return o; // {year, month, day}
}
const dateOnly = (y, m, d) => `${y}-${pad(m)}-${pad(d)}`;
function todayStr() { const t = spParts(); return dateOnly(t.year, t.month, t.day); }
function addDaysStr(str, days) {
  const [y, m, d] = String(str).slice(0, 10).split('-').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d + Number(days || 0)));
  return dateOnly(dt.getUTCFullYear(), dt.getUTCMonth() + 1, dt.getUTCDate());
}
// ISO no meio-dia de Brasília (15h UTC): a data não vira por fuso.
const isoAt = (str) => `${String(str).slice(0, 10)}T15:00:00.000Z`;
const daysFromTodayISO = (n) => isoAt(addDaysStr(todayStr(), n));
// Dia dentro do mês atual (sem voltar para o mês anterior na virada).
function thisMonthISO(daysAgo) {
  const t = spParts();
  return isoAt(dateOnly(t.year, t.month, Math.max(1, t.day - daysAgo)));
}
// Dia em um mês anterior (monthsAgo >= 1), com dia limitado p/ não estourar o mês.
function pastMonthISO(monthsAgo, day) {
  const t = spParts();
  const dt = new Date(Date.UTC(t.year, t.month - 1 - monthsAgo, 1));
  const y = dt.getUTCFullYear(); const m = dt.getUTCMonth() + 1;
  const lastDay = new Date(Date.UTC(y, m, 0)).getUTCDate();
  return isoAt(dateOnly(y, m, Math.min(day || 12, lastDay)));
}
function monthKeyOf(iso) { const p = spParts(new Date(iso)); return p.year * 12 + (p.month - 1); }
function currentMonthKey() { const t = spParts(); return t.year * 12 + (t.month - 1); }
const MONTH_LABELS = ['jan', 'fev', 'mar', 'abr', 'mai', 'jun', 'jul', 'ago', 'set', 'out', 'nov', 'dez'];
function monthLabel(key) {
  const y = Math.floor(key / 12); const m = key % 12;
  return `${MONTH_LABELS[m]}/${String(y).slice(2)}`;
}
const brl = (v) => 'R$ ' + Number(v || 0).toLocaleString('pt-BR', { minimumFractionDigits: 2, maximumFractionDigits: 2 });

// ---------- seed fictício ----------
function seed() {
  const today = todayStr();
  const nc = (n) => (n === null ? null : addDaysStr(today, n)); // nextContact relativo a hoje
  let vSeq = 0;
  const sale = (clientName, segment, value, sellerId, date, extra) => Object.assign({
    id: 'v' + (++vSeq), leadId: null, clientName, segment, value, sellerId,
    status: 'aprovada', date, reviewReason: '', reviewedAt: date,
    group: '', cota: '', administrator: 'Promove Consórcio',
    bidPercent: null, downPayment: 0, installmentOriginal: 0, installmentReduced: 0,
  }, extra || {});

  return {
    companyGoal: 5000000,
    administrators: ADMINISTRATORS.slice(),
    users: [
      { id: 'u1', name: 'Flavio (Gestor Teste)', email: 'gestor@sscapitalprime.teste', password: 'gestor123', role: 'gestor', sellerId: null },
      { id: 'u2', name: 'Administrativo Teste', email: 'admin@sscapitalprime.teste', password: 'admin123', role: 'administrativo', sellerId: null },
      { id: 'u3', name: 'Vendedor Teste 1', email: 'vendedor@sscapitalprime.teste', password: 'vendedor123', role: 'vendedor', sellerId: 's1' },
    ],
    teams: [
      { id: 't1', name: 'Equipe Alpha', goal: 2200000 },
      { id: 't2', name: 'Equipe Beta', goal: 1800000 },
    ],
    sellers: [
      { id: 's1', name: 'Vendedor Teste 1', team: 'Equipe Alpha', teamId: 't1', goal: 600000 },
      { id: 's2', name: 'Vendedora Teste 2', team: 'Equipe Alpha', teamId: 't1', goal: 900000 },
      { id: 's3', name: 'Vendedor Teste 3', team: 'Equipe Beta', teamId: 't2', goal: 900000 },
      { id: 's4', name: 'Vendedora Teste 4', team: 'Equipe Beta', teamId: 't2', goal: 700000 },
      { id: 's5', name: 'Vendedor Teste 5', team: 'Equipe Alpha', teamId: 't1', goal: 500000 },
    ],
    leads: [
      { id: 'l1', name: 'Cliente Inventado Um', phone: '(94) 90000-0001', email: 'cliente.um@exemplo.teste', segment: 'Imóveis', credit: 300000, stage: 'Novo', source: 'Instagram', sellerId: 's1', maritalStatus: 'Casado(a)', group: '', cota: '', administrator: '', nextContact: nc(-2), createdAt: daysFromTodayISO(-3) },
      { id: 'l2', name: 'Cliente Inventada Dois', phone: '(94) 90000-0002', email: '', segment: 'Veículos', credit: 120000, stage: 'Em negociação', source: 'Indicação', sellerId: 's2', maritalStatus: 'Solteiro(a)', group: '1042', cota: '087', administrator: 'Promove Consórcio', nextContact: nc(0), createdAt: daysFromTodayISO(-6) },
      { id: 'l3', name: 'Cliente Inventado Três', phone: '(94) 90000-0003', email: 'cliente.tres@exemplo.teste', segment: 'Crédito Rural', credit: 450000, stage: 'Qualificado', source: 'Tráfego pago', sellerId: 's1', maritalStatus: 'Casado(a)', group: '', cota: '', administrator: '', nextContact: nc(-1), createdAt: daysFromTodayISO(-5) },
      { id: 'l4', name: 'Cliente Inventada Quatro', phone: '(94) 90000-0004', email: '', segment: 'Imóveis', credit: 520000, stage: 'Proposta enviada', source: 'Facebook', sellerId: 's3', maritalStatus: 'União estável', group: '2210', cota: '154', administrator: 'Promove Consórcio', nextContact: nc(2), createdAt: daysFromTodayISO(-8) },
      { id: 'l5', name: 'Cliente Inventado Cinco', phone: '(94) 90000-0005', email: 'cliente.cinco@exemplo.teste', segment: 'Veículos Pesados', credit: 680000, stage: 'Em negociação', source: 'Captação própria', sellerId: 's3', maritalStatus: 'Casado(a)', group: '0931', cota: '042', administrator: 'Administradora Teste B', nextContact: nc(0), createdAt: daysFromTodayISO(-4) },
      { id: 'l6', name: 'Cliente Inventada Seis', phone: '(94) 90000-0006', email: '', segment: 'Veículos', credit: 95000, stage: 'Novo', source: 'TikTok', sellerId: 's4', maritalStatus: 'Solteiro(a)', group: '', cota: '', administrator: '', nextContact: nc(5), createdAt: daysFromTodayISO(-1) },
      { id: 'l7', name: 'Cliente Inventado Sete', phone: '(94) 90000-0007', email: '', segment: 'Imóveis', credit: 250000, stage: 'Qualificado', source: 'Instagram', sellerId: 's5', maritalStatus: 'Divorciado(a)', group: '', cota: '', administrator: '', nextContact: null, createdAt: daysFromTodayISO(-7) },
      { id: 'l8', name: 'Cliente Inventada Oito', phone: '(94) 90000-0008', email: 'cliente.oito@exemplo.teste', segment: 'Crédito Rural', credit: 380000, stage: 'Novo', source: 'WhatsApp', sellerId: 's2', maritalStatus: 'Casado(a)', group: '', cota: '', administrator: '', nextContact: nc(3), createdAt: daysFromTodayISO(0) },
      { id: 'l9', name: 'Cliente Inventado Nove', phone: '(94) 90000-0009', email: '', segment: 'Veículos', credit: 150000, stage: 'Proposta enviada', source: 'Tráfego pago', sellerId: 's4', maritalStatus: 'Solteiro(a)', group: '1187', cota: '210', administrator: 'Promove Consórcio', nextContact: nc(10), createdAt: daysFromTodayISO(-9) },
      { id: 'l10', name: 'Cliente Inventada Dez', phone: '(94) 90000-0010', email: '', segment: 'Imóveis', credit: 200000, stage: 'Perdido', source: 'Facebook', sellerId: 's5', maritalStatus: '', group: '', cota: '', administrator: '', nextContact: null, createdAt: daysFromTodayISO(-12) },
    ],
    surveys: [
      { id: 'q1', leadId: 'l2', clientName: 'Cliente Inventada Dois', sellerId: 's2', want: 'Veículo', details: 'Quer trocar de carro ainda este ano, sem pressa de contemplação imediata.', value: 120000, installment: 1450, urgency: 'Média', deadline: '6 meses', decider: 'Ela mesma', whoDecides: 'Ela mesma', maritalStatus: 'Solteiro(a)', knowsConsorcio: 'Sim', knowsFinanciamento: 'Sim', knowsEmprestimo: 'Não', restriction: 'Não', restrictionWhat: '', bank: 'Banco Exemplo A', hasGuarantor: 'Não', knowsGuarantor: 'Não', guarantorWho: '', createdAt: daysFromTodayISO(-5) },
      { id: 'q2', leadId: 'l4', clientName: 'Cliente Inventada Quatro', sellerId: 's3', want: 'Casa própria', details: 'Saiu do aluguel e quer a casa em até um ano; tem valor guardado para lance.', value: 520000, installment: 3900, urgency: 'Alta', deadline: '12 meses', decider: 'Casal', whoDecides: 'Ela e o companheiro', maritalStatus: 'União estável', knowsConsorcio: 'Não', knowsFinanciamento: 'Sim', knowsEmprestimo: 'Sim', restriction: 'Não', restrictionWhat: '', bank: 'Banco Exemplo B', hasGuarantor: 'Sim', knowsGuarantor: 'Sim', guarantorWho: 'Pai dela', createdAt: daysFromTodayISO(-7) },
      { id: 'q3', leadId: 'l5', clientName: 'Cliente Inventado Cinco', sellerId: 's3', want: 'Caminhão', details: 'Precisa renovar a frota; avalia lance embutido para acelerar.', value: 680000, installment: 7200, urgency: 'Alta', deadline: '3 meses', decider: 'Ele mesmo', whoDecides: 'Ele mesmo', maritalStatus: 'Casado(a)', knowsConsorcio: 'Sim', knowsFinanciamento: 'Sim', knowsEmprestimo: 'Sim', restriction: 'Sim', restrictionWhat: 'Restrição antiga já negociada', bank: 'Banco Exemplo A', hasGuarantor: 'Sim', knowsGuarantor: 'Sim', guarantorWho: 'Esposa', createdAt: daysFromTodayISO(-3) },
    ],
    activities: [
      { id: 'a1', sellerId: 's1', type: 'Ligação', description: 'Ligou para Cliente Inventado Um e deixou recado no WhatsApp.', date: daysFromTodayISO(0), leadId: 'l1' },
      { id: 'a2', sellerId: 's2', type: 'WhatsApp', description: 'Enviou simulação de parcela para Cliente Inventada Dois.', date: daysFromTodayISO(0), leadId: 'l2' },
      { id: 'a3', sellerId: 's3', type: 'Reunião', description: 'Reunião com Cliente Inventada Quatro para fechar proposta.', date: daysFromTodayISO(-1), leadId: 'l4' },
      { id: 'a4', sellerId: 's1', type: 'Retorno', description: 'Retorno para Cliente Inventado Três sobre crédito rural.', date: daysFromTodayISO(-1), leadId: 'l3' },
      { id: 'a5', sellerId: 's4', type: 'WhatsApp', description: 'Primeiro contato com Cliente Inventada Seis (TikTok).', date: daysFromTodayISO(-2), leadId: 'l6' },
      { id: 'a6', sellerId: 's5', type: 'Ligação', description: 'Qualificação inicial de Cliente Inventado Sete.', date: daysFromTodayISO(-3), leadId: 'l7' },
    ],
    sales: [
      // Mês atual (aprovadas): líder s2 com R$ 600 mil
      sale('Cliente Inventada A', 'Imóveis', 350000, 's2', thisMonthISO(6), { group: '2210', cota: '101', bidPercent: 30, downPayment: 105000, installmentOriginal: 2625, installmentReduced: 1838 }),
      sale('Cliente Inventado B', 'Veículos', 250000, 's2', thisMonthISO(2), { group: '1042', cota: '055', bidPercent: 40, downPayment: 100000, installmentOriginal: 3010, installmentReduced: 1806 }),
      sale('Cliente Inventada C', 'Crédito Rural', 480000, 's3', thisMonthISO(4), { group: '0931', cota: '019', administrator: 'Administradora Teste B', bidPercent: 30, downPayment: 144000, installmentOriginal: 3600, installmentReduced: 2520 }),
      sale('Cliente Inventado D', 'Imóveis', 320000, 's1', thisMonthISO(1), { group: '2210', cota: '133', bidPercent: 50, downPayment: 160000, installmentOriginal: 2400, installmentReduced: 1200 }),
      sale('Cliente Inventada E', 'Veículos', 210000, 's4', thisMonthISO(3), { group: '1187', cota: '077', bidPercent: 30, downPayment: 63000, installmentOriginal: 2528, installmentReduced: 1770 }),
      sale('Cliente Inventado F', 'Imóveis', 150000, 's5', thisMonthISO(0), { group: '2210', cota: '201', bidPercent: 40, downPayment: 60000, installmentOriginal: 1125, installmentReduced: 675 }),
      // Aguardando administrativo e devolvida (não contam no ranking)
      sale('Cliente Inventada G', 'Veículos', 90000, 's1', daysFromTodayISO(0), { status: 'aguardando', reviewedAt: null, group: '1042', cota: '300' }),
      sale('Cliente Inventado H', 'Imóveis', 275000, 's4', daysFromTodayISO(-2), { status: 'devolvida', reviewReason: 'Falta o comprovante de pagamento da primeira parcela.', group: '2210', cota: '088' }),
      // Meses anteriores (aprovadas, valores menores — evolução de 6 meses)
      sale('Cliente Inventada I', 'Imóveis', 420000, 's2', pastMonthISO(1, 14)),
      sale('Cliente Inventado J', 'Veículos Pesados', 380000, 's3', pastMonthISO(1, 20)),
      sale('Cliente Inventada K', 'Veículos', 180000, 's1', pastMonthISO(1, 8)),
      sale('Cliente Inventada L', 'Imóveis', 460000, 's3', pastMonthISO(2, 11)),
      sale('Cliente Inventada M', 'Veículos', 220000, 's4', pastMonthISO(2, 18)),
      sale('Cliente Inventado N', 'Crédito Rural', 260000, 's2', pastMonthISO(2, 5)),
      sale('Cliente Inventada O', 'Imóveis', 380000, 's2', pastMonthISO(3, 15)),
      sale('Cliente Inventada P', 'Veículos', 190000, 's5', pastMonthISO(3, 9)),
      sale('Cliente Inventada Q', 'Veículos Pesados', 290000, 's3', pastMonthISO(3, 22)),
      sale('Cliente Inventada R', 'Imóveis', 300000, 's1', pastMonthISO(4, 12)),
      sale('Cliente Inventada S', 'Veículos', 160000, 's4', pastMonthISO(4, 19)),
      sale('Cliente Inventada T', 'Crédito Rural', 280000, 's2', pastMonthISO(4, 6)),
      sale('Cliente Inventada U', 'Imóveis', 260000, 's3', pastMonthISO(5, 13)),
      sale('Cliente Inventada V', 'Veículos', 140000, 's1', pastMonthISO(5, 20)),
      sale('Cliente Inventada W', 'Imóveis', 220000, 's2', pastMonthISO(5, 7)),
    ],
  };
}

// ---------- carga + migração de data.json antigo ----------
let db;
try {
  db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  if (!db.users || !db.sellers) throw new Error('formato inválido');
  migrate(db);
} catch (_) {
  db = seed();
  save();
}
function migrate(d) {
  d.companyGoal = Number(d.companyGoal) || 5000000;
  if (!Array.isArray(d.administrators) || !d.administrators.length) d.administrators = ADMINISTRATORS.slice();
  if (!Array.isArray(d.teams)) d.teams = [];
  if (!Array.isArray(d.leads)) d.leads = [];
  if (!Array.isArray(d.sales)) d.sales = [];
  if (!Array.isArray(d.surveys)) d.surveys = [];
  if (!Array.isArray(d.activities)) d.activities = [];
  // Equipes a partir dos nomes antigos dos vendedores, se faltarem.
  d.sellers.forEach((s) => {
    if (s.goal === undefined) s.goal = 0;
    let team = d.teams.find((t) => t.id === s.teamId) || d.teams.find((t) => t.name === s.team);
    if (!team && s.team && s.team !== 'Sem equipe') {
      team = { id: 't' + crypto.randomBytes(4).toString('hex'), name: s.team, goal: 0 };
      d.teams.push(team);
    }
    s.teamId = team ? team.id : null;
    s.team = team ? team.name : (s.team || 'Sem equipe');
  });
  d.teams.forEach((t) => { if (t.goal === undefined) t.goal = 0; });
  d.leads.forEach((l) => {
    ['maritalStatus', 'group', 'cota', 'administrator', 'email'].forEach((k) => { if (l[k] === undefined) l[k] = ''; });
    if (l.nextContact === undefined) l.nextContact = null;
  });
  d.sales.forEach((s) => {
    ['group', 'cota', 'administrator'].forEach((k) => { if (s[k] === undefined) s[k] = ''; });
    if (s.bidPercent === undefined) s.bidPercent = null;
    ['downPayment', 'installmentOriginal', 'installmentReduced'].forEach((k) => { if (s[k] === undefined) s[k] = 0; });
    if (s.reviewedAt === undefined) s.reviewedAt = s.status === 'aprovada' ? s.date : null;
  });
  save();
}
function save() {
  try { fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2)); } catch (e) { console.error('save:', e.message); }
}

const sessions = new Map(); // token -> userId (memória; some no restart, basta logar de novo)
const uid = (p) => p + crypto.randomBytes(6).toString('hex');
const num = (v, dflt) => (v === undefined || v === null || v === '' ? (dflt || 0) : Number(v) || 0);
const str = (v) => (v === undefined || v === null ? '' : String(v).trim());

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
const sellerName = (id) => { const s = db.sellers.find((x) => x.id === id); return s ? s.name : 'Vendedor'; };
const approvedInMonth = (key) => db.sales.filter((s) => s.status === 'aprovada' && monthKeyOf(s.date) === key);

function ranking() {
  const approved = approvedInMonth(currentMonthKey());
  return db.sellers.map((seller) => {
    const mine = approved.filter((s) => s.sellerId === seller.id);
    return {
      sellerId: seller.id, name: seller.name, team: seller.team, teamId: seller.teamId || null, goal: seller.goal,
      total: mine.reduce((a, s) => a + Number(s.value || 0), 0),
      sales: mine.length, cotas: mine.length, // cada contrato fechado = 1 cota
    };
  }).sort((a, b) => b.total - a.total);
}
function teamRanking() {
  const approved = approvedInMonth(currentMonthKey());
  return db.teams.map((team) => {
    const members = db.sellers.filter((s) => s.teamId === team.id);
    const mine = approved.filter((s) => members.some((m) => m.id === s.sellerId));
    let best = null;
    members.forEach((m) => {
      const total = mine.filter((s) => s.sellerId === m.id).reduce((a, s) => a + Number(s.value || 0), 0);
      if (!best || total > best.total) best = { name: m.name, total };
    });
    return {
      teamId: team.id, name: team.name,
      goal: Number(team.goal) > 0 ? Number(team.goal) : members.reduce((a, m) => a + Number(m.goal || 0), 0),
      total: mine.reduce((a, s) => a + Number(s.value || 0), 0),
      sales: mine.length, cotas: mine.length, sellers: members.length,
      bestSeller: best && best.total > 0 ? best.name : null,
    };
  }).sort((a, b) => b.total - a.total);
}
function charts() {
  const approved = approvedInMonth(currentMonthKey());
  const bySeller = db.sellers.map((seller) => {
    const mine = approved.filter((s) => s.sellerId === seller.id);
    return { name: seller.name, total: mine.reduce((a, s) => a + Number(s.value || 0), 0), cotas: mine.length };
  }).sort((a, b) => b.total - a.total);
  const byTeam = teamRanking().map((t) => ({ name: t.name, total: t.total }));
  const segMap = {};
  approved.forEach((s) => {
    const seg = s.segment || 'Outros';
    if (!segMap[seg]) segMap[seg] = { segment: seg, total: 0, cotas: 0 };
    segMap[seg].total += Number(s.value || 0); segMap[seg].cotas += 1;
  });
  const bySegment = Object.values(segMap).sort((a, b) => b.total - a.total);
  const cur = currentMonthKey();
  const lastMonths = [];
  for (let k = cur - 5; k <= cur; k++) {
    const mine = approvedInMonth(k);
    lastMonths.push({ label: monthLabel(k), total: mine.reduce((a, s) => a + Number(s.value || 0), 0), cotas: mine.length });
  }
  return { bySeller, byTeam, bySegment, lastMonths };
}
function publicState(user) {
  const isSeller = user.role === 'vendedor';
  const mine = (arr) => (isSeller ? arr.filter((x) => x.sellerId === user.sellerId) : arr);
  const leads = mine(db.leads);
  const sales = mine(db.sales);
  const surveys = mine(db.surveys);
  const activities = mine(db.activities);
  const rank = ranking();

  const stageNames = STAGES.concat(leads.map((l) => l.stage).filter((s) => s && !STAGES.includes(s)));
  const funnel = stageNames.map((stage) => {
    const inStage = leads.filter((l) => l.stage === stage);
    return { stage, count: inStage.length, credit: inStage.reduce((a, l) => a + Number(l.credit || 0), 0) };
  });

  const today = todayStr();
  const in7 = addDaysStr(today, 7);
  const followUpCounts = { overdue: 0, today: 0, next7: 0, noDate: 0 };
  leads.filter((l) => !CLOSED_STAGES.includes(l.stage)).forEach((l) => {
    if (!l.nextContact) { followUpCounts.noDate += 1; return; }
    const d = String(l.nextContact).slice(0, 10);
    if (d < today) followUpCounts.overdue += 1;
    else if (d === today) followUpCounts.today += 1;
    else if (d <= in7) followUpCounts.next7 += 1;
  });

  const recent = [];
  sales.forEach((s) => {
    if (s.status === 'aprovada') recent.push({ type: 'aprovacao', text: `Venda aprovada: ${s.clientName} — ${brl(s.value)} (${sellerName(s.sellerId)})`, date: s.reviewedAt || s.date });
    else if (s.status === 'devolvida') recent.push({ type: 'devolucao', text: `Venda devolvida pelo administrativo: ${s.clientName} — ${brl(s.value)} (${sellerName(s.sellerId)})`, date: s.reviewedAt || s.date });
    else recent.push({ type: 'venda', text: `Venda aguardando administrativo: ${s.clientName} — ${brl(s.value)} (${sellerName(s.sellerId)})`, date: s.date });
  });
  leads.forEach((l) => recent.push({ type: 'lead', text: `Novo lead: ${l.name} — ${l.segment} ${brl(l.credit)} (${sellerName(l.sellerId)})`, date: l.createdAt }));
  activities.forEach((a) => recent.push({ type: 'atividade', text: `${a.type}: ${a.description} (${sellerName(a.sellerId)})`, date: a.date }));
  recent.sort((a, b) => new Date(b.date) - new Date(a.date));

  return {
    user: { id: user.id, name: user.name, email: user.email, role: user.role, sellerId: user.sellerId },
    companyGoal: db.companyGoal,
    monthTotal: rank.reduce((a, r) => a + r.total, 0),
    monthCotas: rank.reduce((a, r) => a + r.cotas, 0),
    sellers: db.sellers, leads, sales, ranking: rank,
    pendingCount: db.sales.filter((s) => s.status === 'aguardando').length,
    teams: db.teams,
    surveys, activities,
    teamRanking: teamRanking(),
    charts: charts(),
    funnel,
    recent: recent.slice(0, 10),
    administrators: db.administrators,
    accesses: db.users.map((u) => ({ name: u.name, email: u.email, role: u.role })),
    followUpCounts,
  };
}

const LEAD_FIELDS = ['name', 'phone', 'email', 'segment', 'stage', 'source', 'maritalStatus', 'group', 'cota', 'administrator'];
const SURVEY_FIELDS = ['want', 'details', 'urgency', 'deadline', 'decider', 'whoDecides', 'maritalStatus',
  'knowsConsorcio', 'knowsFinanciamento', 'knowsEmprestimo', 'restriction', 'restrictionWhat', 'bank',
  'hasGuarantor', 'knowsGuarantor', 'guarantorWho'];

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
    const isSeller = user.role === 'vendedor';
    const ownOr403 = (sellerId) => !isSeller || sellerId === user.sellerId;

    if (p === '/api/state' && req.method === 'GET') return send(res, 200, publicState(user));
    if (p === '/api/logout' && req.method === 'POST') {
      sessions.delete((req.headers.authorization || '').slice(7));
      return send(res, 200, { ok: true });
    }

    // ---------- leads ----------
    if (p === '/api/leads' && req.method === 'POST') {
      if (!str(body.name)) return send(res, 400, { error: 'Informe o nome do cliente.' });
      const sellerId = isSeller ? user.sellerId : (body.sellerId || (db.sellers[0] && db.sellers[0].id));
      const lead = {
        id: uid('l'), name: str(body.name), phone: str(body.phone), email: str(body.email),
        segment: body.segment || 'Imóveis', credit: num(body.credit),
        stage: body.stage || 'Novo', source: body.source || 'Captação própria',
        maritalStatus: str(body.maritalStatus), group: str(body.group), cota: str(body.cota),
        administrator: str(body.administrator),
        nextContact: body.nextContact ? String(body.nextContact).slice(0, 10) : null,
        sellerId, createdAt: new Date().toISOString(),
      };
      db.leads.unshift(lead); save();
      return send(res, 201, { lead, state: publicState(user) });
    }
    const followMatch = p.match(/^\/api\/leads\/([^/]+)\/followup$/);
    if (followMatch && req.method === 'POST') {
      const lead = db.leads.find((l) => l.id === followMatch[1]);
      if (!lead) return send(res, 404, { error: 'Lead não encontrado.' });
      if (!ownOr403(lead.sellerId)) return send(res, 403, { error: 'Sem permissão.' });
      let activity = null;
      if (body.action === 'postpone') {
        const base = lead.nextContact ? String(lead.nextContact).slice(0, 10) : todayStr();
        lead.nextContact = addDaysStr(base, num(body.days, 1) || 1);
      } else if (body.action === 'done') {
        activity = {
          id: uid('a'), sellerId: lead.sellerId, type: 'Retorno',
          description: str(body.description) || `Retorno realizado com ${lead.name}.`,
          date: new Date().toISOString(), leadId: lead.id,
        };
        db.activities.unshift(activity);
        lead.nextContact = addDaysStr(todayStr(), num(body.days) || 7);
      } else return send(res, 400, { error: 'Ação inválida.' });
      save();
      return send(res, 200, { lead, activity, state: publicState(user) });
    }
    const leadMatch = p.match(/^\/api\/leads\/([^/]+)$/);
    if (leadMatch && req.method === 'PATCH') {
      const lead = db.leads.find((l) => l.id === leadMatch[1]);
      if (!lead) return send(res, 404, { error: 'Lead não encontrado.' });
      if (!ownOr403(lead.sellerId)) return send(res, 403, { error: 'Sem permissão.' });
      LEAD_FIELDS.forEach((k) => { if (body[k] !== undefined) lead[k] = str(body[k]); });
      if (body.credit !== undefined) lead.credit = num(body.credit);
      if (body.nextContact !== undefined) lead.nextContact = body.nextContact ? String(body.nextContact).slice(0, 10) : null;
      if (body.sellerId !== undefined && user.role === 'gestor') lead.sellerId = body.sellerId;
      save();
      return send(res, 200, { lead, state: publicState(user) });
    }

    // ---------- levantamentos ----------
    if (p === '/api/surveys' && req.method === 'POST') {
      const lead = body.leadId ? db.leads.find((l) => l.id === body.leadId) : null;
      if (body.leadId && !lead) return send(res, 404, { error: 'Lead não encontrado.' });
      if (lead && !ownOr403(lead.sellerId)) return send(res, 403, { error: 'Sem permissão.' });
      const clientName = str(body.clientName) || (lead ? lead.name : '');
      if (!clientName) return send(res, 400, { error: 'Informe o nome do cliente ou selecione um lead.' });
      const survey = {
        id: uid('q'), leadId: lead ? lead.id : null, clientName,
        sellerId: isSeller ? user.sellerId : (lead ? lead.sellerId : (body.sellerId || (db.sellers[0] && db.sellers[0].id))),
        value: num(body.value), installment: num(body.installment),
        createdAt: new Date().toISOString(),
      };
      SURVEY_FIELDS.forEach((k) => { survey[k] = body[k] === undefined ? '' : body[k]; });
      if (!survey.maritalStatus && lead) survey.maritalStatus = lead.maritalStatus || '';
      db.surveys.unshift(survey); save();
      return send(res, 201, { survey, state: publicState(user) });
    }

    // ---------- atividades ----------
    if (p === '/api/activities' && req.method === 'POST') {
      const lead = body.leadId ? db.leads.find((l) => l.id === body.leadId) : null;
      if (body.leadId && !lead) return send(res, 404, { error: 'Lead não encontrado.' });
      if (lead && !ownOr403(lead.sellerId)) return send(res, 403, { error: 'Sem permissão.' });
      if (!str(body.description) && !str(body.type)) return send(res, 400, { error: 'Informe a atividade.' });
      const activity = {
        id: uid('a'),
        sellerId: isSeller ? user.sellerId : (body.sellerId || (lead ? lead.sellerId : (db.sellers[0] && db.sellers[0].id))),
        type: str(body.type) || 'Atividade',
        description: str(body.description),
        date: body.date ? String(body.date) : new Date().toISOString(),
        leadId: lead ? lead.id : null,
      };
      db.activities.unshift(activity); save();
      return send(res, 201, { activity, state: publicState(user) });
    }

    // ---------- vendas ----------
    if (p === '/api/sales' && req.method === 'POST') {
      const lead = db.leads.find((l) => l.id === body.leadId);
      if (!lead) return send(res, 400, { error: 'Selecione um lead para registrar a venda.' });
      if (!ownOr403(lead.sellerId)) return send(res, 403, { error: 'Sem permissão.' });
      const value = num(body.value);
      if (value <= 0) return send(res, 400, { error: 'Informe o valor da venda.' });
      const sale = {
        id: uid('v'), leadId: lead.id, clientName: lead.name, segment: body.segment || lead.segment,
        value, sellerId: lead.sellerId, status: 'aguardando',
        date: new Date().toISOString(), reviewReason: '', reviewedAt: null,
        group: str(body.group) || lead.group || '', cota: str(body.cota) || lead.cota || '',
        administrator: str(body.administrator) || lead.administrator || '',
        bidPercent: body.bidPercent === undefined || body.bidPercent === null || body.bidPercent === '' ? null : num(body.bidPercent),
        downPayment: num(body.downPayment),
        installmentOriginal: num(body.installmentOriginal),
        installmentReduced: num(body.installmentReduced),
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
      sale.reviewedAt = new Date().toISOString();
      save();
      return send(res, 200, { sale, state: publicState(user) });
    }
    const resubmitMatch = p.match(/^\/api\/sales\/([^/]+)\/resubmit$/);
    if (resubmitMatch && req.method === 'POST') {
      const sale = db.sales.find((s) => s.id === resubmitMatch[1]);
      if (!sale) return send(res, 404, { error: 'Venda não encontrada.' });
      if (!ownOr403(sale.sellerId)) return send(res, 403, { error: 'Sem permissão.' });
      sale.status = 'aguardando'; sale.reviewReason = '';
      save();
      return send(res, 200, { sale, state: publicState(user) });
    }
    const saleMatch = p.match(/^\/api\/sales\/([^/]+)$/);
    if (saleMatch && req.method === 'PATCH') {
      const sale = db.sales.find((s) => s.id === saleMatch[1]);
      if (!sale) return send(res, 404, { error: 'Venda não encontrada.' });
      const isOwner = isSeller && sale.sellerId === user.sellerId;
      if (!isOwner && user.role !== 'gestor') return send(res, 403, { error: 'Só o dono da venda ou o gestor edita o valor.' });
      if (body.value !== undefined) {
        const value = num(body.value);
        if (value <= 0) return send(res, 400, { error: 'Informe um valor válido.' });
        sale.value = value;
      }
      ['group', 'cota', 'administrator', 'segment'].forEach((k) => { if (body[k] !== undefined) sale[k] = str(body[k]); });
      if (body.bidPercent !== undefined) sale.bidPercent = body.bidPercent === null || body.bidPercent === '' ? null : num(body.bidPercent);
      ['downPayment', 'installmentOriginal', 'installmentReduced'].forEach((k) => { if (body[k] !== undefined) sale[k] = num(body[k]); });
      save();
      return send(res, 200, { sale, state: publicState(user) });
    }

    // ---------- equipes ----------
    if (p === '/api/teams' && req.method === 'POST') {
      if (user.role !== 'gestor') return send(res, 403, { error: 'Só o gestor cadastra equipes.' });
      if (!str(body.name)) return send(res, 400, { error: 'Informe o nome da equipe.' });
      const team = { id: uid('t'), name: str(body.name), goal: num(body.goal) };
      db.teams.push(team); save();
      return send(res, 201, { team, state: publicState(user) });
    }
    const teamMatch = p.match(/^\/api\/teams\/([^/]+)$/);
    if (teamMatch && req.method === 'PATCH') {
      if (user.role !== 'gestor') return send(res, 403, { error: 'Só o gestor altera equipes.' });
      const team = db.teams.find((t) => t.id === teamMatch[1]);
      if (!team) return send(res, 404, { error: 'Equipe não encontrada.' });
      if (str(body.name)) {
        team.name = str(body.name);
        db.sellers.forEach((s) => { if (s.teamId === team.id) s.team = team.name; });
      }
      if (body.goal !== undefined) team.goal = num(body.goal);
      save();
      return send(res, 200, { team, state: publicState(user) });
    }

    // ---------- vendedores / configurações ----------
    if (p === '/api/sellers' && req.method === 'POST') {
      if (user.role !== 'gestor') return send(res, 403, { error: 'Só o gestor cadastra vendedores.' });
      if (!str(body.name)) return send(res, 400, { error: 'Informe o nome.' });
      const team = db.teams.find((t) => t.id === body.teamId) || db.teams.find((t) => t.name === body.team) || null;
      const seller = {
        id: uid('s'), name: str(body.name),
        team: team ? team.name : (body.team || 'Sem equipe'),
        teamId: team ? team.id : null,
        goal: num(body.goal),
      };
      db.sellers.push(seller); save();
      return send(res, 201, { seller, state: publicState(user) });
    }
    const sellerMatch = p.match(/^\/api\/sellers\/([^/]+)$/);
    if (sellerMatch && req.method === 'PATCH') {
      if (user.role !== 'gestor') return send(res, 403, { error: 'Só o gestor altera metas.' });
      const seller = db.sellers.find((s) => s.id === sellerMatch[1]);
      if (!seller) return send(res, 404, { error: 'Vendedor não encontrado.' });
      if (body.goal !== undefined) seller.goal = num(body.goal);
      if (str(body.name)) seller.name = str(body.name);
      if (body.teamId !== undefined) {
        const team = db.teams.find((t) => t.id === body.teamId) || null;
        seller.teamId = team ? team.id : null;
        seller.team = team ? team.name : 'Sem equipe';
      } else if (body.team) {
        const team = db.teams.find((t) => t.name === body.team) || null;
        seller.team = body.team;
        seller.teamId = team ? team.id : seller.teamId;
      }
      save();
      return send(res, 200, { seller, state: publicState(user) });
    }
    if (p === '/api/settings' && req.method === 'PATCH') {
      if (user.role !== 'gestor') return send(res, 403, { error: 'Só o gestor altera a meta da empresa.' });
      if (body.companyGoal !== undefined) db.companyGoal = num(body.companyGoal) || db.companyGoal;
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
