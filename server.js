'use strict';
/**
 * CRM SS Capital Prime — oficial standalone (Fase 1)
 * Servidor Node puro, zero dependências.
 *
 * - Serve o frontend estático de public/ e a API JSON em /api/*
 * - Dados persistidos em db.json (CRM_DATA_DIR ou ./data), escrita atômica
 * - Senhas com scrypt + sal; sessão por cookie HttpOnly com token hasheado
 * - Permissões conferidas no servidor em todas as rotas
 * - Trava de finalização: venda só nasce completa (422 + missing[])
 * - Só venda "aprovada" conta em dashboard/ranking/gráficos (1 venda = 1 cota)
 */
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const zlib = require('node:zlib');

const PORT = Number(process.env.PORT || 3000);
const HOST = '0.0.0.0';
const fsSync = require('node:fs');
const PUBLIC_DIR = fsSync.existsSync(path.join(__dirname, 'public', 'index.html'))
  ? path.join(__dirname, 'public')
  : __dirname;
const DATA_DIR = process.env.CRM_DATA_DIR
  ? path.resolve(process.env.CRM_DATA_DIR)
  : path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
/* Documentos/áudios dos clientes: fora da área pública (nunca servidos como
 * estático); só saem por rota autenticada com permissão conferida. */
const UPLOADS_DIR = path.join(DATA_DIR, 'uploads');
// Marcador de bloqueio: db.json corrompido NUNCA reabre o setup. Enquanto o
// marcador existir a API responde 503; remoção é manual, após recuperar o banco.
const DB_BLOCK_FILE = path.join(DATA_DIR, 'db.BLOQUEADO.txt');
/* Auditoria append-only (A6): uma linha JSON por evento sensível,
 * no diretório de dados (fora da área pública). Sem senha, token,
 * CPF ou conteúdo de documento — só quem, quando, papel e o quê. */
const AUDIT_FILE = path.join(DATA_DIR, 'audit.log');
const SESSION_DAYS = 30;
/* Nome da empresa (decisão do Flavio em 2026-12-14): o nome completo
 * vigente é "SS Capital Prime Empreendimentos". Base antiga com o nome
 * padrão anterior gravado migra sozinha na carga; nome personalizado
 * pelo gestor é preservado. */
const COMPANY_NAME_DEFAULT = 'SS Capital Prime Empreendimentos';
const COMPANY_NAME_LEGACY = 'SS Capital Prime — Soluções em Consórcio';
/* Modo TV (sala de reunião): a sessão desliza enquanto a TV está ligada
   (keepalive autenticado), mas com teto absoluto desde a criação —
   login esquecido na TV não vira acesso eterno. */
const SESSION_MAX_DAYS = 90;
const MAX_BODY_BYTES = Math.max(1024, Number(process.env.CRM_MAX_BODY_BYTES) || 10 * 1024 * 1024);
const MAX_VALUE = 999999999; // teto são para crédito/metas/valores (R$)
const LOGIN_MAX_FAILURES = Math.max(1, Number(process.env.CRM_LOGIN_MAX_FAILURES) || 10);
const LOGIN_WINDOW_MS = Math.max(1000, Number(process.env.CRM_LOGIN_WINDOW_MS) || 10 * 60 * 1000);
/* Setup inicial: decisão do Flavio (dono/gestor) em 2026-12-13 — o
 * primeiro acesso é SEM token por padrão: nome, e-mail e senha bastam.
 * A trava com token vira proteção OPCIONAL: só existe quando
 * CRM_SETUP_TOKEN está definido no ambiente (recomendado ao subir o
 * link oficial). Sem a variável, nenhum token é pedido nem gerado. */
const SETUP_TOKEN_ENV = typeof process.env.CRM_SETUP_TOKEN === 'string'
  ? process.env.CRM_SETUP_TOKEN.trim() : '';
/* X-Forwarded-For só é confiável atrás de proxy conhecido (A5):
 * sem CRM_TRUST_PROXY=1 vale o endereço real da conexão (socket). */
const TRUST_PROXY = process.env.CRM_TRUST_PROXY === '1';
let dbBlocked = false;
const DB_BLOCKED_MSG = 'CRM em manutenção no momento. Nenhum dado foi apagado. '
  + 'Fale com o suporte antes de continuar.';

const SEGMENTS = ['veiculos', 'imoveis', 'pesados', 'rural', 'outros'];
const STAGES = ['novo', 'contato', 'qualificacao', 'proposta', 'negociacao', 'fechado_ganho', 'fechado_perdido'];
const SOURCES = ['tiktok', 'facebook', 'instagram', 'trafego_pago', 'captacao_propria', 'whatsapp', 'indicacao', 'site', 'evento'];
const MARITAL = ['solteiro', 'casado', 'uniao_estavel', 'divorciado', 'viuvo'];
const ROLES = ['gestor', 'administrativo', 'vendedor'];
const ACTIVITY_TYPES = ['ligacao', 'whatsapp', 'reuniao', 'visita'];
const GUARANTOR = ['sim', 'nao', 'nao_sabe'];
/* Documentos fixados no cliente (uma vaga por categoria; enviar de novo
 * substitui). Os 4 primeiros travam a finalização; o comprovante de
 * pagamento trava a aprovação; o áudio da pré-checagem nunca trava. */
const DOC_CATEGORIES = [
  { key: 'documento_pessoal', label: 'Documento pessoal', required: true },
  { key: 'comprovante_residencia', label: 'Comprovante de residência', required: true },
  { key: 'comprovante_renda', label: 'Comprovante de renda', required: true },
  { key: 'contrato_proposta', label: 'Contrato ou proposta assinada', required: true },
  { key: 'comprovante_pagamento', label: 'Comprovante de pagamento', required: false },
  { key: 'pre_checagem', label: 'Áudio da pré-checagem', required: false, audio: true },
];
const DOC_CATEGORY_KEYS = DOC_CATEGORIES.map((c) => c.key);
const REQUIRED_DOC_KEYS = DOC_CATEGORIES.filter((c) => c.required).map((c) => c.key);
const MAX_DOC_BYTES = 8 * 1024 * 1024;
const MAX_AUDIO_BYTES = 16 * 1024 * 1024;

// ---------------------------------------------------------------- utilidades
class HttpError extends Error {
  constructor(status, message, missing) {
    super(message);
    this.status = status;
    if (missing) this.missing = missing;
  }
}
const bad = (msg) => new HttpError(400, msg);
const forbidden = (msg) => new HttpError(403, msg || 'Sem permissão para esta ação.');
const notFound = (msg) => new HttpError(404, msg || 'Registro não encontrado.');

const uid = () => crypto.randomUUID();
const nowIso = () => new Date().toISOString();
const str = (v) => (typeof v === 'string' ? v.trim() : v == null ? '' : String(v).trim());
/** Texto com teto de tamanho (rejeita em vez de truncar silenciosamente). */
function capStr(v, max, label) {
  const text = str(v);
  if (text.length > max) throw bad(`${label} muito longo (máximo ${max} caracteres).`);
  return text;
}

/** Aceita número ou texto ("1234.56" / "1.234,56"); devolve null se vazio/inválido. */
function num(v) {
  if (typeof v === 'number') return Number.isFinite(v) ? v : null;
  if (typeof v !== 'string' || !v.trim()) return null;
  let s = v.trim().replace(/[R$\s]/g, '');
  if (s.includes(',')) s = s.replace(/\./g, '').replace(',', '.');
  const n = Number(s);
  return Number.isFinite(n) ? n : null;
}
const numOr = (v, fallback) => {
  const n = num(v);
  return n === null ? fallback : n;
};
const bool = (v, fallback = false) => (typeof v === 'boolean' ? v : fallback);
/** Número validado: rejeita negativo, não-numérico e acima do teto. null/'' = ausente. */
function numField(v, label, { min = 0, max = MAX_VALUE } = {}) {
  if (v === null || v === undefined || v === '') return null;
  const n = num(v);
  if (n === null) throw bad(`${label} inválido.`);
  if (n < min) throw bad(`${label} não pode ser negativo.`);
  if (n > max) throw bad(`${label} acima do limite permitido.`);
  return n;
}

/** Data de hoje (YYYY-MM-DD) no fuso de São Paulo. */
function todaySP() {
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: 'America/Sao_Paulo', year: 'numeric', month: '2-digit', day: '2-digit',
  }).format(new Date());
}
function addDays(dateStr, days) {
  const d = new Date(`${dateStr}T12:00:00Z`);
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}
function isDateStr(v) {
  if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(v)) return false;
  const [y, m, d] = v.split('-').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  // Rejeita data inexistente (ex.: 2026-02-31 rolaria para março).
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d;
}
const isMonthStr = (v) => typeof v === 'string' && /^\d{4}-(0[1-9]|1[0-2])$/.test(v);
function shiftMonth(month, delta) {
  const [y, m] = month.split('-').map(Number);
  const d = new Date(Date.UTC(y, m - 1 + delta, 1));
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
}

const validEmail = (v) => /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(str(v));
const digits = (v) => str(v).replace(/\D/g, '');
const fullName = (v) => str(v).split(/\s+/).filter((w) => w.length >= 2).length >= 2;

/** Valida CPF pelos dígitos verificadores (rejeita sequências repetidas). */
function validCpf(v) {
  const cpf = digits(v);
  if (cpf.length !== 11 || /^(\d)\1{10}$/.test(cpf)) return false;
  for (const len of [9, 10]) {
    let sum = 0;
    for (let i = 0; i < len; i++) sum += Number(cpf[i]) * (len + 1 - i);
    const check = (sum * 10) % 11 % 10;
    if (check !== Number(cpf[len])) return false;
  }
  return true;
}

// ------------------------------------------------------------------- banco
function emptyDb() {
  return {
    version: 1,
    settings: { companyName: COMPANY_NAME_DEFAULT, companyGoal: 5000000 },
    administradoras: [{ id: uid(), name: 'Promove Consórcio', linear: false, awardPrimary: true }],
    users: [], sessions: [], sellers: [], teams: [],
    leads: [], sales: [], surveys: [], activities: [], documents: [],
    celebrations: [], celebrationSeq: 0,
    /* Comissões: grade ÚNICA por administradora + código 1–7 (vale para
     * imóvel, autos, pesados e demais segmentos), com cronograma de
     * parcelas de recebimento totalmente editável — cada representante
     * tem a sua comissão (3%, 5%...), nada travado em 4,50%. A grade da
     * Promove (4,50% sobre a carta total, confirmada pelo Flavio) vem
     * cadastrada como ponto de partida editável; outras administradoras
     * começam em branco. */
    commissions: [], commissionSettings: {}, payrollPayments: [], borderoChecks: [],
  };
}

/** Seed de demonstração: dados claramente fictícios, sem nenhum login. */
function seedDemo(db) {
  const team = { id: uid(), name: 'Equipe Demo', goal: 2000000, logo: null };
  const sellers = [
    { id: uid(), name: 'Vendedora Demo', email: 'demo1@exemplo.invalid', phone: '11999990001', teamId: team.id, goal: 1000000, photo: null, active: true },
    { id: uid(), name: 'Vendedor Demo', email: 'demo2@exemplo.invalid', phone: '11999990002', teamId: team.id, goal: 1000000, photo: null, active: true },
  ];
  const today = todaySP();
  const lead = {
    id: uid(), name: 'Cliente Fictício', phone: '11988887777', email: 'cliente@exemplo.invalid',
    cpf: '52998224725', maritalStatus: 'solteiro', spouse: null, segment: 'imoveis', credit: 500000,
    source: 'indicacao', stage: 'fechado_ganho', sellerId: sellers[0].id,
    administradoraId: db.administradoras[0].id, group: 'DEMO-1', quota: '001',
    nextContact: null, notes: 'Registro de demonstração (fictício).',
    createdAt: nowIso(), updatedAt: nowIso(),
  };
  const sale = {
    id: uid(), leadId: lead.id, sellerId: sellers[0].id, value: 500000, segment: 'imoveis',
    date: today, group: 'DEMO-1', quota: '001', administradoraId: db.administradoras[0].id,
    code: 4, bidPercent: 30, bidValue: 150000, netCredit: 350000, dm: 0, entryValue: 10000,
    installmentOriginal: 3200, installmentReduced: 2400, status: 'aprovada',
    review: { by: 'demo', at: nowIso(), reason: '', checklist: { docs: true, preCheck: true, payment: true, receipt: true } },
    preCheckPending: false, createdAt: nowIso(), updatedAt: nowIso(),
  };
  db.teams.push(team);
  db.sellers.push(...sellers);
  db.leads.push(lead);
  db.sales.push(sale);
  /* Documentos fictícios da demonstração (arquivos reais na área privada,
   * para a trava e a abertura funcionarem também no seed). */
  try {
    fs.mkdirSync(UPLOADS_DIR, { recursive: true });
    const pdf = Buffer.from('%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n'
      + '2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n'
      + '3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 300 200]>>endobj\n'
      + 'trailer<</Root 1 0 R>>\n%%EOF\n');
    const png = Buffer.from(
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=',
      'base64');
    const wav = Buffer.alloc(44 + 1600);
    wav.write('RIFF', 0); wav.writeUInt32LE(36 + 1600, 4); wav.write('WAVEfmt ', 8);
    wav.writeUInt32LE(16, 16); wav.writeUInt16LE(1, 20); wav.writeUInt16LE(1, 22);
    wav.writeUInt32LE(8000, 24); wav.writeUInt32LE(16000, 28);
    wav.writeUInt16LE(2, 32); wav.writeUInt16LE(16, 34);
    wav.write('data', 36); wav.writeUInt32LE(1600, 40);
    const demoDocs = [
      ['documento_pessoal', 'documento-demo.png', 'image/png', png, 'png'],
      ['comprovante_residencia', 'residencia-demo.pdf', 'application/pdf', pdf, 'pdf'],
      ['comprovante_renda', 'renda-demo.pdf', 'application/pdf', pdf, 'pdf'],
      ['contrato_proposta', 'contrato-demo.pdf', 'application/pdf', pdf, 'pdf'],
      ['comprovante_pagamento', 'pagamento-demo.png', 'image/png', png, 'png'],
      ['pre_checagem', 'pre-checagem-demo.wav', 'audio/wav', wav, 'wav'],
    ];
    for (const [category, fileName, mime, bytes, ext] of demoDocs) {
      const storedName = `${uid()}.${ext}`;
      fs.writeFileSync(path.join(UPLOADS_DIR, storedName), bytes);
      db.documents.push({
        id: uid(), leadId: lead.id, category, fileName, mime,
        size: bytes.length, storedName, uploadedBy: 'demo', uploadedAt: nowIso(),
      });
    }
  } catch { /* seed sem documentos continua válido como demonstração */ }
}

let db;
/** Marca explícita da administradora principal da premiação (A4):
 *  o papel NÃO depende mais do nome. Banco antigo sem o campo em
 *  nenhum registro herda a marca uma única vez se o nome contiver
 *  "promove"; depois disso, renomear não desliga nada e outra
 *  administradora com "promove" no nome não herda o papel.
 *  Só uma marcada por vez: a primeira marcada vence. */
function normalizeAdministradoras(list) {
  const adms = Array.isArray(list) ? list.filter((a) => a && typeof a === 'object') : [];
  const hasField = adms.some((a) => Object.prototype.hasOwnProperty.call(a, 'awardPrimary'));
  let marked = false;
  for (const adm of adms) {
    if (!hasField && !marked && /promove/i.test(str(adm.name))) {
      adm.awardPrimary = true;
      marked = true;
    } else if (adm.awardPrimary === true && !marked) {
      marked = true;
    } else {
      adm.awardPrimary = false;
    }
    if (typeof adm.linear !== 'boolean') adm.linear = adm.linear === true;
  }
  return adms;
}
function loadDb() {
  fs.mkdirSync(DATA_DIR, { recursive: true }); // mkdir só aqui, não a cada save
  try { fs.mkdirSync(UPLOADS_DIR, { recursive: true }); } catch { /* upload tenta de novo */ }
  if (fs.existsSync(DB_BLOCK_FILE)) {
    // Bloqueio manual pendente: não lê nem sobrescreve nada até remoção manual.
    dbBlocked = true;
    db = emptyDb();
    console.error(`Banco bloqueado: remova ${DB_BLOCK_FILE} somente após recuperar o db.json.`);
    return;
  }
  if (!fs.existsSync(DB_FILE)) {
    db = emptyDb();
    if (process.env.CRM_SEED_DEMO === '1') {
      seedDemo(db);
      backfillCommissions(); // venda aprovada da demonstração ganha comissão
    }
    saveDb();
    return;
  }
  try {
    db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    if (!db || typeof db !== 'object' || Array.isArray(db)) throw new Error('formato inesperado');
    for (const key of ['users', 'sessions', 'sellers', 'teams', 'leads', 'sales',
      'surveys', 'activities', 'administradoras', 'documents', 'celebrations',
      'commissions', 'payrollPayments', 'borderoChecks']) {
      if (db[key] !== undefined && !Array.isArray(db[key])) throw new Error(`coleção ${key} inválida`);
    }
    /* Usuário inválido na lista = banco adulterado/corrompido: bloqueia
       em manutenção (503), nunca trata como "sem usuários" p/ setup. */
    if (Array.isArray(db.users)) {
      for (const u of db.users) {
        if (!u || typeof u !== 'object' || Array.isArray(u)
          || typeof u.id !== 'string' || !u.id
          || !validEmail(u.email) || !ROLES.includes(u.role)
          || typeof u.salt !== 'string' || !u.salt
          || typeof u.passHash !== 'string' || !u.passHash) {
          throw new Error('lista de usuários inválida');
        }
      }
    }
    /* Banco parseável COM dados (leads/vendas/documentos/equipe...) mas
       SEM nenhum usuário NÃO reabre o setup: seria tomar a empresa de
       quem já tem cliente cadastrado. Bloqueia em manutenção (503),
       igual banco corrompido, até recuperação manual. Banco realmente
       vazio (sem dados) continua abrindo o primeiro acesso. */
    const hasBusinessData = ['leads', 'sales', 'documents', 'sellers', 'teams',
      'surveys', 'activities', 'commissions', 'payrollPayments', 'borderoChecks']
      .some((key) => Array.isArray(db[key]) && db[key].length > 0);
    if (hasBusinessData && (!Array.isArray(db.users) || db.users.length === 0)) {
      throw new Error('banco com dados mas sem usuários (setup não reabre)');
    }
  } catch (err) {
    // Banco corrompido: preserva o original, grava marcador e BLOQUEIA a API
    // (503). Nunca reabre setup nem sobrescreve com banco vazio.
    const backup = path.join(DATA_DIR, `db.corrompido-${Date.now()}.json`);
    try { fs.renameSync(DB_FILE, backup); } catch { /* mantém onde está */ }
    fs.writeFileSync(DB_BLOCK_FILE,
      `db.json ilegível em ${nowIso()} (${err.message}).\n`
      + `Original preservado como ${path.basename(backup)}.\n`
      + 'Para voltar: restaure um db.json válido nesta pasta e apague este marcador.\n');
    dbBlocked = true;
    db = emptyDb();
    console.error(`db.json ilegível (${err.message}); preservado em ${backup}; API bloqueada (503).`);
    return;
  }
  // Garante as coleções esperadas mesmo em bancos antigos/parciais.
  const base = emptyDb();
  for (const key of Object.keys(base)) if (db[key] === undefined) db[key] = base[key];
  if (!db.settings || typeof db.settings.companyGoal !== 'number') db.settings = base.settings;
  /* Migração suave do nome da empresa: sem nome gravado ou com o nome
   * padrão antigo, passa ao vigente; personalizado fica como está. */
  if (typeof db.settings.companyName !== 'string' || !db.settings.companyName.trim()
    || db.settings.companyName.trim() === COMPANY_NAME_LEGACY) {
    db.settings.companyName = COMPANY_NAME_DEFAULT;
  }
  /* Vendas antigas sem carta líquida: calcula pela fórmula (carta
   * contratada − lance embutido) sem travar nada; persiste no próximo save. */
  for (const sale of db.sales) {
    if (sale && !sale.isTest && (sale.netCredit === undefined || sale.netCredit === null)
      && num(sale.value) > 0) {
      sale.netCredit = Math.max(0,
        Math.round((num(sale.value) - (num(sale.bidValue) || 0)) * 100) / 100);
    }
  }
  if (!Number.isInteger(db.celebrationSeq) || db.celebrationSeq < 0) db.celebrationSeq = 0;
  db.administradoras = normalizeAdministradoras(db.administradoras);
  db.commissionSettings = normalizeCommissionSettings(db.commissionSettings);
  /* Venda real já aprovada antes do módulo de Comissões ganha a comissão
   * dela (a receber, sem valor até o gestor cadastrar o percentual).
   * Venda de teste nunca gera comissão. */
  backfillCommissions();
}

/** Escrita atômica: grava em arquivo temporário e renomeia por cima. */
function saveDb() {
  if (dbBlocked) throw new HttpError(503, DB_BLOCKED_MSG);
  const tmp = `${DB_FILE}.tmp-${process.pid}`;
  const fd = fs.openSync(tmp, 'w');
  try {
    fs.writeSync(fd, JSON.stringify(db)); // compacto
    fs.fsyncSync(fd); // garante os bytes em disco antes do rename
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, DB_FILE);
  try { // fsync do diretório (durabilidade do rename), quando o SO permite
    const dirFd = fs.openSync(DATA_DIR, 'r');
    try { fs.fsyncSync(dirFd); } finally { fs.closeSync(dirFd); }
  } catch { /* alguns sistemas não permitem; rename já é atômico */ }
}

// ------------------------------------------------------------- autenticação
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const passHash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, passHash };
}
function verifyPassword(password, user) {
  const candidate = crypto.scryptSync(password, user.salt, 64);
  const stored = Buffer.from(user.passHash, 'hex');
  return stored.length === candidate.length && crypto.timingSafeEqual(stored, candidate);
}
const tokenHash = (token) => crypto.createHash('sha256').update(token).digest('hex');

/** Registra evento de auditoria (append-only). Nunca quebra a operação
 *  principal se o disco falhar, mas deixa o erro no log do servidor. */
function audit(event, user, details = {}) {
  const safe = {};
  for (const [key, value] of Object.entries(details || {})) {
    if (/password|senha|token|cpf|documento|secret/i.test(key)) continue;
    if (value === null || typeof value === 'number' || typeof value === 'boolean') safe[key] = value;
    else if (typeof value === 'string') safe[key] = value.slice(0, 300);
  }
  const entry = {
    at: nowIso(), event,
    userId: user ? user.id : null,
    userName: user ? user.name : null,
    role: user ? user.role : null,
    ...safe,
  };
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.appendFileSync(AUDIT_FILE, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
  } catch (err) {
    console.error('Falha ao gravar auditoria:', err.message);
  }
}

/** Trava opcional do setup: só há token se CRM_SETUP_TOKEN estiver definido. */
function setupTokenRequired() {
  return Boolean(SETUP_TOKEN_ENV);
}
function setupTokenOk(candidate) {
  const expected = SETUP_TOKEN_ENV;
  if (!expected) return true; // sem a variável, primeiro acesso é sem token
  if (typeof candidate !== 'string' || !candidate) return false;
  /* Compara hashes: tempo constante e sem vazar o tamanho do token. */
  const a = crypto.createHash('sha256').update(candidate).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

/* Senhas novas/redefinidas (A5): mínimo de 12 caracteres e nada de
 * senha comum óbvia. Senha antiga já gravada continua entrando no
 * login — a regra vale só ao criar, trocar ou redefinir. */
const COMMON_PASSWORDS = new Set([
  '123456', '1234567', '12345678', '123456789', '1234567890', '12345678901',
  '123456789012', '123456789123', '012345678901', '111111111111', '000000000000',
  'qwerty', 'qwerty123', 'qwerty1234', 'qwerty12345', 'qwerty123456',
  'senha123', 'senha1234', 'senha12345', 'senha123456', 'senha1234567',
  'password', 'password1', 'password12', 'password123', 'password1234',
  'admin123', 'admin1234', 'admin12345', 'admin123456', 'administrador',
  'consorcio123', 'consorcio1234', 'sscapitalprime', 'capitalprime',
  'promove123', 'promove1234', 'mudar123456', 'trocar123456', 'abc123456789',
]);
function isWeakNewPassword(password) {
  const normalized = password.normalize('NFD').replace(/[\u0300-\u036f]/g, '')
    .toLowerCase().replace(/[^a-z0-9]/g, '');
  if (!normalized) return true;
  if (COMMON_PASSWORDS.has(normalized)) return true;
  if (/^(senha|password|admin|qwerty|consorcio|promove)\d+$/.test(normalized)) return true;
  if (/^(.)\1+$/.test(normalized)) return true; // repetição de um caractere só
  /* Padrão curto repetido (abcabcabcabc, 121212121212, senhasenha...). */
  for (let unit = 1; unit <= 4; unit++) {
    if (normalized.length % unit === 0
      && normalized === normalized.slice(0, unit).repeat(normalized.length / unit)) return true;
  }
  /* Sequência simples crescente/decrescente (123456789012, abcdefghijkl). */
  const codes = [...normalized].map((c) => c.charCodeAt(0));
  const ascending = codes.every((c, i) => i === 0 || c === codes[i - 1] + 1);
  const descending = codes.every((c, i) => i === 0 || c === codes[i - 1] - 1);
  if (ascending || descending) return true;
  /* Fileira do teclado (qwertyuiopasdf, asdfghjkl123...). */
  const rows = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm', '0123456789'];
  return rows.some((row) => row.includes(normalized)
    || [...row].reverse().join('').includes(normalized));
}
function validateNewPassword(password, label = 'A senha') {
  if (typeof password !== 'string' || password.length < 12) {
    throw bad(`${label} precisa ter pelo menos 12 caracteres. `
      + 'Use uma frase-senha fácil de lembrar e difícil de adivinhar, '
      + 'ex.: três ou quatro palavras juntas com um número.');
  }
  if (password.length > 200) throw bad('Senha muito longa (máximo 200 caracteres).');
  if (isWeakNewPassword(password)) {
    throw bad('Essa senha é muito comum e fácil de adivinhar. '
      + 'Escolha uma frase-senha diferente, com pelo menos 12 caracteres.');
  }
  return password;
}

function publicUser(user, { omitPhoto = false } = {}) {
  if (!user) return null;
  const { passHash, salt, ...rest } = user;
  if (omitPhoto) {
    // Dedupe: em users[] a foto de quem tem sellerId já viaja em sellers[].
    delete rest.photo;
    return rest;
  }
  // Vendedor vinculado sem foto própria herda a foto do cadastro (ranking/pódio).
  if (!rest.photo && rest.sellerId && typeof db !== 'undefined' && db) {
    const seller = db.sellers.find((x) => x.id === rest.sellerId);
    if (seller && seller.photo) rest.photo = seller.photo;
  }
  if (rest.photo === undefined) rest.photo = null;
  return rest;
}
function sessionCookie(req, token, maxAgeSeconds) {
  /* Proxy pode mandar lista ("https, http"): vale o primeiro valor. */
  const proto = str(req.headers['x-forwarded-proto']).split(',')[0].trim().toLowerCase();
  const secure = (proto === 'https' || process.env.CRM_COOKIE_SECURE === '1') ? '; Secure' : '';
  return `crm_session=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${maxAgeSeconds}${secure}`;
}
function createSession(res, req, userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  db.sessions = db.sessions.filter((s) => s.expiresAt > Date.now());
  const now = Date.now();
  db.sessions.push({
    tokenHash: tokenHash(token), userId,
    createdAt: now, expiresAt: now + SESSION_DAYS * 864e5,
  });
  saveDb();
  res.setHeader('Set-Cookie', sessionCookie(req, token, SESSION_DAYS * 86400));
}
/* Renova a sessão atual (Modo TV ligado): desliza o vencimento sem
   passar do teto absoluto de SESSION_MAX_DAYS desde a criação.
   Sessão antiga sem createdAt ganha o teto a partir de agora. */
function renewSession(res, req) {
  const token = sessionToken(req);
  if (!token) return null;
  const session = db.sessions.find((x) => x.tokenHash === tokenHash(token));
  if (!session || session.expiresAt <= Date.now()) return null;
  const now = Date.now();
  if (!Number.isFinite(session.createdAt)) session.createdAt = now;
  const cap = session.createdAt + SESSION_MAX_DAYS * 864e5;
  session.expiresAt = Math.min(now + SESSION_DAYS * 864e5, cap);
  saveDb();
  const maxAge = Math.max(0, Math.floor((session.expiresAt - now) / 1000));
  res.setHeader('Set-Cookie', sessionCookie(req, token, maxAge));
  return session;
}
function sessionToken(req) {
  const cookie = req.headers.cookie || '';
  for (const part of cookie.split(';')) {
    const [name, ...rest] = part.trim().split('=');
    if (name === 'crm_session') return rest.join('=');
  }
  return null;
}
function currentUser(req) {
  const token = sessionToken(req);
  if (!token) return null;
  const session = db.sessions.find((s) => s.tokenHash === tokenHash(token));
  if (!session || session.expiresAt <= Date.now()) return null;
  const user = db.users.find((u) => u.id === session.userId);
  return user && user.active ? user : null;
}
function requireUser(req) {
  const user = currentUser(req);
  if (!user) throw new HttpError(401, 'Sessão expirada. Faça login novamente.');
  return user;
}
function requireRole(user, roles, msg) {
  if (!roles.includes(user.role)) throw forbidden(msg);
}
const isGestor = (u) => u.role === 'gestor';
const isVendedor = (u) => u.role === 'vendedor';
const isAdministrativo = (u) => u.role === 'administrativo';
/** Administrativo só lê e revisa: nunca cria/edita/exclui registros de venda. */
function requireNotAdministrativo(user) {
  if (isAdministrativo(user)) {
    throw forbidden('O administrativo só consulta e revisa vendas; não cria nem edita registros.');
  }
}
/**
 * Vendedor só enxerga/edita registros do próprio sellerId.
 * Registro com sellerId null (sem dono) NÃO é acessível ao vendedor.
 */
function assertOwns(user, sellerId) {
  if (isVendedor(user) && (!user.sellerId || !sellerId || sellerId !== user.sellerId)) {
    throw forbidden('Você só pode acessar os seus próprios registros.');
  }
}
/** Acesso de vendedor sem vínculo não opera registros (legado/corrompido). */
function requireSellerLink(user) {
  if (isVendedor(user) && !user.sellerId) {
    throw forbidden('Seu acesso de vendedor não está vinculado a um cadastro. Fale com o gestor.');
  }
}

// -------------------------------------------------------------- documentos
const docCategory = (key) => DOC_CATEGORIES.find((c) => c.key === key) || null;
const documentsOfLead = (leadId) => (db.documents || []).filter((d) => d.leadId === leadId);
const documentOf = (leadId, category) => documentsOfLead(leadId)
  .find((d) => d.category === category) || null;
const documentFileExists = (doc) => !!(doc && doc.storedName
  && fs.existsSync(path.join(UPLOADS_DIR, path.basename(doc.storedName))));
const hasPreCheckAudio = (leadId) => documentFileExists(documentOf(leadId, 'pre_checagem'));
/** Metadados seguros p/ o frontend: nunca expõe o nome guardado em disco. */
function publicDocument(doc) {
  if (!doc) return null;
  const uploader = db.users.find((u) => u.id === doc.uploadedBy);
  return {
    id: doc.id, leadId: doc.leadId, category: doc.category,
    label: (docCategory(doc.category) || {}).label || doc.category,
    fileName: doc.fileName, mime: doc.mime, size: doc.size,
    uploadedBy: doc.uploadedBy, uploadedByName: uploader ? uploader.name : null,
    uploadedAt: doc.uploadedAt, url: `/api/documents/${doc.id}/file`,
  };
}
function documentsPayload(lead) {
  return DOC_CATEGORIES.map((cat) => {
    const doc = documentOf(lead.id, cat.key);
    return {
      key: cat.key, label: cat.label, required: !!cat.required, audio: !!cat.audio,
      status: doc ? 'fixado' : cat.audio ? 'pendente' : 'faltando',
      document: publicDocument(doc),
    };
  });
}
/** Venda real ativa do cliente (aguardando/aprovada): documento obrigatório
 *  não pode ser excluído dela — só substituído. */
const activeSaleOfLead = (leadId) => db.sales.some((s) => s.leadId === leadId && !s.isTest
  && (s.status === 'aguardando' || s.status === 'aprovada'));

// ------------------------------------------------------------------- trava
/**
 * Trava de finalização. Recebe o lead e os dados de fechamento (venda ou
 * campos equivalentes) e devolve a lista do que falta (vazia = completo):
 * dados do cliente, fechamento e os 4 documentos obrigatórios fixados.
 * Comprovante de pagamento trava a aprovação; áudio da pré-checagem
 * nunca trava (só alerta âmbar até ser fixado).
 */
function closingMissing(lead, sale) {
  const missing = [];
  if (!lead) return ['lead vinculado'];
  if (!fullName(lead.name)) missing.push('nome completo do cliente');
  if (digits(lead.phone).length < 10) missing.push('telefone/WhatsApp do cliente');
  if (!validEmail(lead.email)) missing.push('e-mail válido do cliente');
  if (!validCpf(lead.cpf)) missing.push('CPF válido do cliente');
  if (lead.maritalStatus === 'casado' || lead.maritalStatus === 'uniao_estavel') {
    const sp = lead.spouse || {};
    if (!fullName(sp.name)) missing.push('nome completo do cônjuge');
    if (digits(sp.phone).length < 10) missing.push('telefone do cônjuge');
    if (!validEmail(sp.email)) missing.push('e-mail válido do cônjuge');
    if (!validCpf(sp.cpf)) missing.push('CPF válido do cônjuge');
  }
  if (!sale.sellerId && !lead.sellerId) missing.push('vendedor');
  if (!(num(lead.credit) > 0)) missing.push('crédito');
  if (!str(sale.group || lead.group)) missing.push('grupo');
  if (!str(sale.quota || lead.quota)) missing.push('cota');
  const adminId = sale.administradoraId || lead.administradoraId;
  if (!adminId || !db.administradoras.some((a) => a.id === adminId)) missing.push('administradora');
  const bid = num(sale.bidPercent);
  if (!(bid > 0 && bid <= 100)) missing.push('lance (%)');
  if (num(sale.entryValue) === null || num(sale.entryValue) < 0) missing.push('valor de entrada');
  if (!(num(sale.installmentOriginal) > 0)) missing.push('parcela original');
  if (!(num(sale.installmentReduced) > 0)) missing.push('parcela reduzida');
  if (!isDateStr(sale.date)) missing.push('data da venda');
  if (!(num(sale.value) > 0)) missing.push('carta contratada (valor da venda)');
  for (const key of REQUIRED_DOC_KEYS) {
    if (!documentFileExists(documentOf(lead.id, key))) {
      missing.push(`${docCategory(key).label.toLowerCase()} fixado`);
    }
  }
  return missing;
}
function assertClosingComplete(lead, sale) {
  const missing = closingMissing(lead, sale);
  if (missing.length) {
    throw new HttpError(422, `Ficha incompleta. Falta: ${missing.join(', ')}.`, missing);
  }
}

// --------------------------------------------------------- entrada de dados
function enumOr(value, allowed, fallback, label) {
  if (value === undefined || value === null || value === '') return fallback;
  if (!allowed.includes(value)) throw bad(`${label} inválido.`);
  return value;
}
const MAX_IMAGE_CHARS = 1000000;
function imageOrNull(value, label) {
  if (value === undefined) return undefined;
  if (value === null || value === '') return null;
  // Só data URL JPG/PNG/WebP em base64: sem https (SSRF/rastreio) e sem SVG (script).
  if (typeof value !== 'string' || value.length > MAX_IMAGE_CHARS
    || !/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/]+={0,2}$/.test(value)) {
    throw bad(`${label} inválida. Envie uma imagem JPG, PNG ou WebP.`);
  }
  return value;
}

/**
 * Foto de perfil do usuário logado: só data URL JPG/PNG/WebP em base64,
 * com teto de tamanho (o navegador já reduz para ~512px antes de enviar).
 */
const MAX_PROFILE_PHOTO_BYTES = 750 * 1024;
function profilePhotoOrNull(value) {
  if (value === undefined) return undefined;
  if (value === null || value === '') return null;
  const match = typeof value === 'string'
    ? value.match(/^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/]+={0,2})$/)
    : null;
  if (!match) {
    throw bad('Foto inválida. Envie uma imagem JPG, PNG ou WebP.');
  }
  const base64 = match[2];
  if (base64.length % 4 !== 0) throw bad('Foto inválida. Envie uma imagem JPG, PNG ou WebP.');
  const bytes = Buffer.from(base64, 'base64');
  if (!bytes.length) throw bad('Foto inválida. Envie uma imagem JPG, PNG ou WebP.');
  if (bytes.length > MAX_PROFILE_PHOTO_BYTES) {
    throw bad('Foto muito grande. Escolha uma imagem menor (até 750 KB depois da redução).');
  }
  return value;
}
/** Mantém foto do usuário e do cadastro de vendedor vinculado em sincronia. */
function syncUserSellerPhoto(user, photo) {
  user.photo = photo;
  if (user.sellerId) {
    const seller = db.sellers.find((x) => x.id === user.sellerId);
    if (seller) seller.photo = photo;
  }
}
function syncSellerUserPhoto(seller, photo) {
  seller.photo = photo;
  for (const u of db.users) if (u.sellerId === seller.id) u.photo = photo;
}
function birthDateOrEmpty(value, label) {
  if (value === undefined) return undefined;
  const date = capStr(value, 10, label);
  if (!date) return '';
  if (!isDateStr(date)) throw bad(`${label} inválida.`);
  if (date > todaySP()) throw bad(`${label} não pode ser futura.`);
  return date;
}
function sanitizeSpouse(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const spouse = {
    name: capStr(raw.name, 160, 'Nome do cônjuge'), phone: capStr(raw.phone, 32, 'Telefone do cônjuge'),
    email: capStr(raw.email, 254, 'E-mail do cônjuge').toLowerCase(), cpf: digits(raw.cpf).slice(0, 11),
    rg: capStr(raw.rg, 32, 'RG do cônjuge'),
    birthDate: birthDateOrEmpty(raw.birthDate, 'Data de nascimento do cônjuge') || '',
  };
  return Object.values(spouse).some(Boolean) ? spouse : null;
}

/** Vendedor desligado (active:false) mantém perfil, leads, vendas e
 *  histórico salvos p/ recapitulação do gestor, mas não recebe lead
 *  nem venda nova. Editar registro que já era dele continua liberado. */
function assertSellerCanReceive(sellerId, currentSellerId) {
  if (!sellerId || sellerId === currentSellerId) return;
  const seller = db.sellers.find((x) => x.id === sellerId);
  if (seller && seller.active === false) {
    throw bad('Este vendedor está desligado e não recebe leads ou vendas novas. Redistribua para um vendedor ativo.');
  }
}

/** Monta/atualiza um lead a partir do corpo, respeitando o papel do usuário.
 *  O dono (sellerId) só é definido na criação ou numa transferência
 *  explícita (opts.allowSellerChange, PUT do lead pelo gestor): ficha e
 *  reenvio de venda nunca transferem o lead de vendedor por tabela. */
function applyLeadFields(lead, body, user, opts = {}) {
  requireSellerLink(user);
  const previousSellerId = lead.sellerId || null;
  const set = (key, value) => { if (value !== undefined) lead[key] = value; };
  set('name', body.name !== undefined ? capStr(body.name, 160, 'Nome') : undefined);
  set('phone', body.phone !== undefined ? capStr(body.phone, 32, 'Telefone') : undefined);
  set('email', body.email !== undefined ? capStr(body.email, 254, 'E-mail').toLowerCase() : undefined);
  set('cpf', body.cpf !== undefined ? digits(body.cpf).slice(0, 11) : undefined);
  // Campos da Ficha Cadastral (preenchidos pelo administrativo junto à
  // administradora): ficam salvos no cliente, sem virar trava nova.
  set('rg', body.rg !== undefined ? capStr(body.rg, 32, 'RG') : undefined);
  set('rgIssuer', body.rgIssuer !== undefined ? capStr(body.rgIssuer, 64, 'Órgão emissor do RG') : undefined);
  set('birthDate', birthDateOrEmpty(body.birthDate, 'Data de nascimento'));
  set('profession', body.profession !== undefined ? capStr(body.profession, 120, 'Profissão') : undefined);
  set('monthlyIncome', body.monthlyIncome !== undefined
    ? numField(body.monthlyIncome, 'Renda mensal') : undefined);
  set('address', body.address !== undefined ? capStr(body.address, 200, 'Endereço') : undefined);
  set('addressNumber', body.addressNumber !== undefined
    ? capStr(body.addressNumber, 32, 'Número do endereço') : undefined);
  set('addressComplement', body.addressComplement !== undefined
    ? capStr(body.addressComplement, 120, 'Complemento do endereço') : undefined);
  set('neighborhood', body.neighborhood !== undefined ? capStr(body.neighborhood, 120, 'Bairro') : undefined);
  set('city', body.city !== undefined ? capStr(body.city, 120, 'Cidade') : undefined);
  set('state', body.state !== undefined
    ? capStr(body.state, 2, 'UF').toUpperCase() : undefined);
  set('zipCode', body.zipCode !== undefined ? digits(body.zipCode).slice(0, 8) : undefined);
  if (lead.state && !/^[A-Z]{2}$/.test(lead.state)) throw bad('UF inválida. Use a sigla com 2 letras.');
  if (lead.zipCode && lead.zipCode.length !== 8) throw bad('CEP inválido. Informe os 8 dígitos.');
  set('maritalStatus', body.maritalStatus !== undefined
    ? enumOr(body.maritalStatus, MARITAL, 'solteiro', 'Estado civil') : undefined);
  if (body.spouse !== undefined) lead.spouse = sanitizeSpouse(body.spouse);
  set('segment', body.segment !== undefined
    ? enumOr(body.segment, SEGMENTS, 'outros', 'Segmento') : undefined);
  set('credit', body.credit !== undefined ? (numField(body.credit, 'Crédito') ?? 0) : undefined);
  set('source', body.source !== undefined
    ? enumOr(body.source, SOURCES, 'captacao_propria', 'Captação') : undefined);
  set('stage', body.stage !== undefined
    ? enumOr(body.stage, STAGES, 'novo', 'Etapa') : undefined);
  set('administradoraId', body.administradoraId !== undefined
    ? (str(body.administradoraId) || null) : undefined);
  set('group', body.group !== undefined ? capStr(body.group, 64, 'Grupo') : undefined);
  set('quota', body.quota !== undefined ? capStr(body.quota, 64, 'Cota') : undefined);
  if (body.nextContact !== undefined) {
    if (body.nextContact && !isDateStr(body.nextContact)) throw bad('Data de retorno inválida.');
    lead.nextContact = body.nextContact || null;
  }
  set('notes', body.notes !== undefined ? capStr(body.notes, 2000, 'Observações') : undefined);
  if (opts.creation) {
    // Na criação: vendedor é sempre o dono; gestor pode cadastrar p/ outro.
    if (isVendedor(user)) lead.sellerId = user.sellerId;
    else if (body.sellerId !== undefined) lead.sellerId = str(body.sellerId) || null;
  } else if (opts.allowSellerChange && !isVendedor(user) && body.sellerId !== undefined) {
    lead.sellerId = str(body.sellerId) || null;
  }
  /* Fora isso o sellerId fica como está: vendedor editando o próprio
     lead não muda nada, e reenvio/ficha não roubam nem transferem. */
  if (lead.sellerId && !db.sellers.some((s) => s.id === lead.sellerId)) throw bad('Vendedor não encontrado.');
  assertSellerCanReceive(lead.sellerId, opts.creation ? null : previousSellerId);
  if (lead.administradoraId && !db.administradoras.some((a) => a.id === lead.administradoraId)) {
    throw bad('Administradora não encontrada.');
  }
  return lead;
}
function newLead(body, user) {
  const lead = {
    id: uid(), name: '', phone: '', email: '', cpf: '', rg: '', rgIssuer: '',
    birthDate: '', profession: '', monthlyIncome: null,
    address: '', addressNumber: '', addressComplement: '', neighborhood: '',
    city: '', state: '', zipCode: '', maritalStatus: 'solteiro',
    spouse: null, segment: 'outros', credit: 0, source: 'captacao_propria',
    stage: 'novo', sellerId: null, administradoraId: null, group: '', quota: '',
    nextContact: null, notes: '', originalSellerId: null, sellerHistory: [],
    createdAt: nowIso(), updatedAt: nowIso(),
  };
  applyLeadFields(lead, body, user, { creation: true });
  if (!lead.name) throw bad('Informe o nome do cliente.');
  return lead;
}

/** Código da tabela/comissão (COD 1 a 7): vazio é aceito (venda antiga
 *  sem código não trava), qualquer outro valor é recusado. */
function codeOrNull(value) {
  if (value === undefined) return undefined;
  if (value === null || value === '') return null;
  const n = typeof value === 'string' && /^[1-7]$/.test(value.trim())
    ? Number(value.trim()) : value;
  if (!Number.isInteger(n) || n < 1 || n > 7) {
    throw bad('Código inválido. Selecione de Código 1 a Código 7.');
  }
  return n;
}

/* Assembleia do grupo (ensino do Flavio em 2026-12-13): a venda
 * aprovada pelo administrativo, com o código selecionado, lança
 * AUTOMATICAMENTE no borderô da semana como previsto/aguardando
 * assembleia. Só depois que o cliente é checado e a assembleia
 * passa — etapa confirmada pelo administrativo ou gestor, com a
 * data — o borderô fica pronto para enviar. Antes disso o
 * checklist bloqueia selar/gerar PDF/CSV (liberar só com motivo
 * registrado do gestor). Valores continuam só do gestor. */
function emptyAssembly() {
  return { date: '', confirmedAt: null, confirmedBy: null, confirmedByName: '' };
}
function assemblyOf(sale) {
  const raw = sale && sale.assembly && typeof sale.assembly === 'object'
    ? sale.assembly : {};
  return {
    date: isDateStr(raw.date) ? raw.date : '',
    confirmedAt: raw.confirmedAt || null,
    confirmedBy: raw.confirmedBy || null,
    confirmedByName: str(raw.confirmedByName),
  };
}
function assemblyConfirmed(sale) {
  const a = assemblyOf(sale);
  return !!(a.date && a.confirmedAt);
}
/** Aplica data/confirmação da assembleia vindas do administrativo
 *  ou gestor. Confirmar exige data não futura (assembleia passada).
 *  Nunca aceita confirmação forjada do vendedor: só rotas de
 *  revisão/assembleia chamam isto. */
function applyAssembly(sale, body, user) {
  const current = assemblyOf(sale);
  let date = current.date;
  if (body.assemblyDate !== undefined) {
    date = capStr(body.assemblyDate, 10, 'Data da assembleia');
    if (date && !isDateStr(date)) throw bad('Data da assembleia inválida.');
  }
  const wantsConfirm = body.assemblyConfirmed !== undefined
    ? bool(body.assemblyConfirmed) : !!current.confirmedAt;
  if (wantsConfirm) {
    if (!date) throw bad('Informe a data da assembleia para confirmar que ela já passou.');
    if (isDateStr(sale.date) && date < sale.date) {
      throw bad('A data da assembleia não pode ser anterior à data da venda. Confira a data digitada.');
    }
    if (date > todaySP()) {
      throw bad('A assembleia ainda não passou: a data informada é futura. '
        + 'Deixe como aguardando assembleia até ela acontecer.');
    }
    sale.assembly = {
      date,
      confirmedAt: current.confirmedAt && current.date === date
        ? current.confirmedAt : nowIso(),
      confirmedBy: user.id, confirmedByName: user.name,
    };
  } else {
    sale.assembly = { date, confirmedAt: null, confirmedBy: null, confirmedByName: '' };
  }
  return sale.assembly;
}
/** Venda aprovada editada/devolvida volta p/ conferência: a
 *  confirmação da assembleia cai junto (data fica p/ reaproveitar)
 *  para o borderô não sair pronto sem nova aprovação. */
function resetAssemblyConfirmation(sale) {
  if (!sale) return;
  const a = assemblyOf(sale);
  sale.assembly = { date: a.date, confirmedAt: null, confirmedBy: null, confirmedByName: '' };
}

/** Campos de fechamento vindos do corpo (venda nova, edição ou reenvio). */
const SALE_NUM_LABELS = {
  value: 'Carta contratada', bidValue: 'Valor do lance', dm: 'DM',
  entryValue: 'Valor de entrada', installmentOriginal: 'Parcela original',
  installmentReduced: 'Parcela reduzida',
};
/** Carta líquida automática: carta contratada − lance embutido.
 *  Sem lance, o cliente pega a carta inteira. null se ainda não há carta. */
function autoNetCredit(sale) {
  if (!(num(sale.value) > 0)) return null;
  return Math.max(0, Math.round((num(sale.value) - (num(sale.bidValue) || 0)) * 100) / 100);
}
/** Grupo/cota/administradora vazios na venda herdam do lead: nunca
 *  grava vazio por cima nem apaga o que o lead já tinha. */
function backfillSaleFromLead(sale, lead) {
  if (!sale || !lead) return sale;
  if (!str(sale.group) && str(lead.group)) sale.group = lead.group;
  if (!str(sale.quota) && str(lead.quota)) sale.quota = lead.quota;
  if (!sale.administradoraId && lead.administradoraId) {
    sale.administradoraId = lead.administradoraId;
  }
  return sale;
}
function applySaleFields(sale, body, lead) {
  // Ausência (undefined) preserva; null explícito volta a "faltando" na trava
  // (entrada zerada de propósito é aceita, ausente não; DM saiu da
  // tela/trava a pedido do Flavio — dado antigo com DM continua aceito.)
  for (const key of Object.keys(SALE_NUM_LABELS)) {
    if (body[key] !== undefined) sale[key] = numField(body[key], SALE_NUM_LABELS[key]);
  }
  if (body.bidPercent !== undefined) {
    sale.bidPercent = numField(body.bidPercent, 'Lance (%)', { max: 100 });
  }
  if (body.segment !== undefined) sale.segment = enumOr(body.segment, SEGMENTS, lead.segment, 'Segmento');
  if (body.date !== undefined) {
    sale.date = capStr(body.date, 10, 'Data da venda');
    if (sale.date && !isDateStr(sale.date)) throw bad('Data da venda inválida.');
    if (sale.date && sale.date > todaySP()) throw bad('A data da venda não pode ser futura.');
  }
  if (body.group !== undefined) sale.group = capStr(body.group, 64, 'Grupo');
  if (body.quota !== undefined) sale.quota = capStr(body.quota, 64, 'Cota');
  if (body.administradoraId !== undefined) sale.administradoraId = str(body.administradoraId) || null;
  if (body.code !== undefined) sale.code = codeOrNull(body.code);
  // preCheckPending NUNCA vem do cliente: deriva do áudio fixado/revisão.
  // Lance recalculado no servidor: percentual x carta contratada.
  if (num(sale.bidPercent) > 0 && num(sale.value) > 0) {
    sale.bidValue = Math.round(sale.value * sale.bidPercent) / 100;
  }
  /* Carta líquida que o cliente pega: automática (contratada − lance
   * embutido), mas editável manualmente quando a administradora informa
   * outro líquido. Valor manual diferente da fórmula fica marcado
   * (netCreditManual) e não é sobrescrito ao mudar carta/lance; apagar o
   * campo volta para a fórmula. Venda antiga sem líquida ganha a fórmula. */
  if (body.netCredit !== undefined) {
    const manual = numField(body.netCredit, 'Carta líquida');
    if (manual === null) {
      sale.netCreditManual = false;
      sale.netCredit = autoNetCredit(sale);
    } else {
      sale.netCredit = manual;
      sale.netCreditManual = manual !== autoNetCredit(sale);
    }
  } else if (!sale.netCreditManual) {
    sale.netCredit = autoNetCredit(sale);
  }
  if (sale.netCredit !== null && sale.netCredit !== undefined
    && num(sale.value) > 0 && sale.netCredit > num(sale.value)) {
    throw bad('Carta líquida não pode ser maior que a carta contratada. Confira os valores.');
  }
  backfillSaleFromLead(sale, lead);
  return sale;
}

/** Unicidade: mesma administradora+grupo+cota em venda ativa (aguardando/aprovada). */
function assertNoDuplicateSale(sale) {
  /* Grupo/cota numéricos comparam sem zeros à esquerda: 056 = 56. */
  const norm = (v) => {
    const text = str(v).toUpperCase();
    return /^\d+$/.test(text) ? text.replace(/^0+(?=\d)/, '') : text;
  };
  if (!sale.administradoraId || !norm(sale.group) || !norm(sale.quota)) return;
  const dup = db.sales.some((other) => other.id !== sale.id
    && !other.isTest
    && (other.status === 'aguardando' || other.status === 'aprovada')
    && other.administradoraId === sale.administradoraId
    && norm(other.group) === norm(sale.group)
    && norm(other.quota) === norm(sale.quota));
  if (dup) {
    throw new HttpError(409,
      'Já existe uma venda ativa (aguardando ou aprovada) para esta administradora, grupo e cota. '
      + 'Confira se não é lançamento duplicado.');
  }
}

// --------------------------------------------------------------- comissões
/**
 * Módulo de Comissões — grade ÚNICA por administradora + código 1–7.
 * - A primeira grade vale para TODOS os segmentos (imóvel, autos,
 *   pesados, rural e demais) — correção do Flavio em 2026-12-12 ao ver
 *   a tela com grades separadas. Não há grade por segmento.
 * - Promove: grade confirmada pelo Flavio (planilha do representante):
 *   4,50% sobre a CARTA TOTAL CONTRATADA em todos os códigos, com o
 *   cronograma da primeira grade (Autos/Motos) — código 1 pinga por
 *   mais parcelas, código 7 antecipa quase tudo na 1ª.
 * - TOTALMENTE EDITÁVEL: percentuais por código/parcela livres, total
 *   recalcula sozinho, sem travar em 4,50% — ao vender o CRM, cada
 *   representante cadastra a comissão dele (3%, 5%...).
 * - Outras administradoras: grade própria editável, começando em branco
 *   (nenhum percentual inventado); sem grade, comissão nasce sem valor.
 * - Periodicidade por administradora, editável: Promove paga
 *   SEMANALMENTE (1ª parcela na semana da venda, seguintes semana a
 *   semana); outras começam mensais. A comissão nasce na aprovação
 *   com as parcelas previstas (dueDate + dueMonth). Cada parcela é
 *   marcada recebida/paga individualmente; parcela prevista pode ser
 *   ANTECIPADA manualmente pelo gestor, com motivo (ex.: parcela
 *   embutida no cliente), mudando a data/semana prevista no borderô.
 * - Venda devolvida/editada cancela a comissão com motivo; reaprovar
 *   cria outra. Venda de teste NUNCA gera comissão.
 * - Mudar a grade recalcula só parcelas previstas (recebida/paga é
 *   dinheiro que já se moveu e fica congelada).
 * - Imposto do CNPJ: a administradora paga a comissão do
 *   representante MENOS o imposto (ensino do Flavio: 6%). O
 *   percentual é editável por administradora (padrão 6%; 0 = sem
 *   desconto) e tudo mostra comissão BRUTA, desconto de imposto e
 *   LÍQUIDA a receber. O desconto NÃO altera a premiação/salário
 *   do vendedor; na folha do dia 1º ele entra como líquido
 *   recebido em caixa para conferir contra o caixa necessário.
 */
const COMMISSION_BASES = ['total', 'liquida'];
const COMMISSION_PERIODICITIES = ['semanal', 'mensal'];
/* Imposto do CNPJ descontado pela administradora ao pagar a
   comissão do representante: padrão 6%, editável pelo gestor
   por administradora (0 desliga o desconto). */
const DEFAULT_TAX_PERCENT = 6;
/** Premiação do vendedor (correção do Flavio): empresa paga
 *  premiação, não repasse direto. Promove: batendo R$ 350.000 ou
 *  mais vendido NO MÊS CALENDÁRIO, o vendedor ganha 0,6% sobre o
 *  TOTAL vendido no mês, independente de quanto passar da meta
 *  (350.000 x 0,6% = R$ 2.100; 500.000 x 0,6% = R$ 3.000).
 *  Esse percentual gera o valor TOTAL a ganhar: dentro dele já
 *  está o salário mínimo; a premiação é só a diferença acima do
 *  salário (2.100 - 1.621 = 479). Nunca somar o total com o
 *  salário de novo. Percentual editável pelo gestor (padrão 0,6%
 *  na Promove, em branco nas outras administradoras). Abaixo da
 *  meta mensal recebe só o salário mínimo (hoje R$ 1.621,
 *  editável). O borderô da Promove continua semanal; só a
 *  apuração da meta, do salário e da gratificação linear é mensal. */
function normalizeAward(raw, adm) {
  const safe = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const minSold = num(safe.minSold);
  const minimumWage = num(safe.minimumWage);
  const awardPercent = num(safe.awardPercent);
  const linearBonusPercent = num(safe.linearBonusPercent);
  return {
    minSold: minSold !== null && minSold >= 0 ? round2(minSold)
      : (isAwardPrimaryAdm(adm) ? 350000 : null),
    minimumWage: minimumWage !== null && minimumWage >= 0 ? round2(minimumWage)
      : (isAwardPrimaryAdm(adm) ? 1621 : null),
    /* Percentual sobre o vendido no mês ao bater a meta. Formato
       antigo por faixas é ignorado na migração: Promove volta ao
       padrão de 0,6% e as outras ficam em branco até cadastrar. */
    awardPercent: awardPercent !== null && awardPercent >= 0
      ? awardPercent : (isAwardPrimaryAdm(adm) ? 0.6 : null),
    /* Gratificação linear: batendo a meta principal (Promove),
       0,1% sobre o vendido nas administradoras lineares (sem adesão). */
    linearBonusPercent: linearBonusPercent !== null && linearBonusPercent >= 0
      ? linearBonusPercent : (isAwardPrimaryAdm(adm) ? 0.1 : null),
  };
}
/* Grupos antigos da grade por segmento — só para migrar banco salvo
 * no formato anterior para a grade única (a primeira grade vence). */
const LEGACY_COMMISSION_GROUPS = ['autos_motos', 'imovel_pesados', 'outros'];
const round2 = (v) => Math.round(numOr(v, 0) * 100) / 100;
const round4 = (v) => Math.round(numOr(v, 0) * 10000) / 10000;

/* Grade Promove do representante (aba "VIP SL" da planilha do Flavio),
 * grade ÚNICA para todos os segmentos: percentuais por parcela de
 * comissão do cronograma da primeira grade; cada código soma 4,50%.
 * É só o ponto de partida editável — o gestor pode trocar qualquer
 * percentual e o total recalcula (outro representante pode usar
 * 3%, 5% ou o que for a comissão dele). */
const PROMOVE_GRADE = {
  1: [0.5, 0.2, 0.2, 0.55, 0.65, 0.6, 0.6, 0.6, 0.6],
  2: [2, 0.2, 0.3, 0.4, 0.4, 0.4, 0.4, 0.4],
  3: [2.5, 0.2, 0.2, 0.3, 0.4, 0.5, 0.4],
  4: [3, 0.1, 0.2, 0.3, 0.5, 0.4],
  5: [3.5, 0.1, 0.2, 0.3, 0.4],
  6: [4, 0.2, 0.3],
  7: [4.2, 0.1, 0.2],
};
const blankSchedules = () => Object.fromEntries(
  [1, 2, 3, 4, 5, 6, 7].map((c) => [c, []]));
const cloneSchedules = (src) => JSON.parse(JSON.stringify(src));
/* Administradora principal da premiação: marca explícita no cadastro
 * (awardPrimary), nunca o nome. Hoje é a Promove; renomear a empresa
 * não desliga premiação/padrões e outra com "promove" no nome não
 * herda o papel sem a marca. */
const isAwardPrimaryAdm = (adm) => !!adm && adm.awardPrimary === true;
function commissionDueDate(baseDate, idx, periodicity) {
  const base = isDateStr(baseDate) ? baseDate
    : isMonthStr(str(baseDate).slice(0, 7)) ? `${str(baseDate).slice(0, 7)}-01` : todaySP();
  if (periodicity === 'semanal') return addDays(base, idx * 7);
  const [y, m, d] = base.split('-').map(Number);
  const target = new Date(Date.UTC(y, m - 1 + idx, 1));
  const lastDay = new Date(Date.UTC(target.getUTCFullYear(), target.getUTCMonth() + 1, 0)).getUTCDate();
  target.setUTCDate(Math.min(d, lastDay));
  return target.toISOString().slice(0, 10);
}
function normalizeScheduleList(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (const v of raw.slice(0, 36)) {
    const n = num(v);
    if (n === null || n < 0 || n > 100) return [];
    out.push(round4(n));
  }
  while (out.length && out[out.length - 1] === 0) out.pop();
  if (out.reduce((t, v) => t + v, 0) > 100.0001) return [];
  return out;
}
/** Grade única {1..7:[percentuais]}. Aceita também o formato antigo
 *  por segmento {autos_motos|imovel_pesados|outros:{1..7:[...]}}:
 *  a PRIMEIRA grade (Autos/Motos) vale para todos; código vazio nela
 *  aproveita o cronograma salvo no grupo seguinte, para não perder
 *  grade que o gestor já tinha editado. */
function normalizeSchedules(raw) {
  const out = blankSchedules();
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return out;
  for (let code = 1; code <= 7; code++) {
    if (raw[code] !== undefined) {
      out[code] = normalizeScheduleList(raw[code]);
      continue;
    }
    for (const group of LEGACY_COMMISSION_GROUPS) {
      const g = raw[group];
      if (!g || typeof g !== 'object' || Array.isArray(g)) continue;
      const list = normalizeScheduleList(g[code]);
      if (list.length) { out[code] = list; break; }
    }
  }
  return out;
}
const scheduleSum = (list) => round4((list || []).reduce((t, v) => t + (Number(v) || 0), 0));
const schedulesHaveAny = (schedules) =>
  [1, 2, 3, 4, 5, 6, 7].some((c) => (schedules[c] || []).length > 0);

/** Configuração sã mesmo vinda de banco antigo/adulterado. Promove sem
 *  grade salva recebe a grade confirmada; grade salva (mesmo vazia, se
 *  o gestor apagou) é respeitada. Rates antigas viram parcela única. */
function normalizeCommissionSettings(raw) {
  const out = {};
  const adms = (typeof db !== 'undefined' && db && Array.isArray(db.administradoras))
    ? db.administradoras : [];
  const source = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const ids = new Set([...Object.keys(source), ...adms.map((a) => a.id)]);
  for (const admId of ids) {
    const cfg = source[admId];
    const adm = adms.find((a) => a.id === admId);
    if ((!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) && !isAwardPrimaryAdm(adm)) continue;
    const safe = cfg && typeof cfg === 'object' && !Array.isArray(cfg) ? cfg : {};
    let schedules;
    if (safe.schedules !== undefined) {
      schedules = normalizeSchedules(safe.schedules);
    } else if (isAwardPrimaryAdm(adm)) {
      schedules = cloneSchedules(PROMOVE_GRADE);
    } else {
      schedules = blankSchedules();
      const rawRates = safe.rates && typeof safe.rates === 'object' && !Array.isArray(safe.rates)
        ? safe.rates : {};
      for (let code = 1; code <= 7; code++) {
        const n = num(rawRates[code]);
        if (n !== null && n > 0 && n <= 100) schedules[code] = [round4(n)];
      }
    }
    /* rates = total por código da grade única (compatibilidade/tela);
     * recalcula dos percentuais editados, sem travar em 4,50%. */
    const rates = {};
    for (let code = 1; code <= 7; code++) {
      const sum = scheduleSum(schedules[code]);
      rates[code] = sum > 0 ? sum : null;
    }
    const taxRaw = num(safe.taxPercent);
    out[admId] = {
      base: COMMISSION_BASES.includes(safe.base) ? safe.base : 'total',
      periodicity: COMMISSION_PERIODICITIES.includes(safe.periodicity)
        ? safe.periodicity : (isAwardPrimaryAdm(adm) ? 'semanal' : 'mensal'),
      /* Sem percentual salvo (ou apagado): padrão de 6% do CNPJ.
         Zero explícito é respeitado (sem desconto). */
      taxPercent: taxRaw !== null && taxRaw >= 0 && taxRaw <= 100
        ? round4(taxRaw) : DEFAULT_TAX_PERCENT,
      award: normalizeAward(safe.award, adm),
      rates, schedules,
    };
  }
  return out;
}
function commissionConfigFor(administradoraId) {
  const settings = normalizeCommissionSettings(db.commissionSettings);
  if (administradoraId && settings[administradoraId]) return settings[administradoraId];
  return {
    base: 'total', periodicity: 'mensal', taxPercent: DEFAULT_TAX_PERCENT,
    award: { minSold: null, minimumWage: null, awardPercent: null, linearBonusPercent: null },
    rates: { 1: null, 2: null, 3: null, 4: null, 5: null, 6: null, 7: null },
    schedules: blankSchedules(),
  };
}
/** Desconto de imposto do CNPJ sobre um valor bruto de comissão.
 *  Valor negativo (ajuste de diferença) desconta proporcional. */
function taxForAmount(amount, taxPercent) {
  if (amount === null || amount === undefined) return null;
  const pctTax = num(taxPercent);
  const rate = pctTax !== null && pctTax >= 0 && pctTax <= 100
    ? pctTax : DEFAULT_TAX_PERCENT;
  return round2(amount * rate / 100);
}
function netForAmount(amount, taxPercent) {
  if (amount === null || amount === undefined) return null;
  return round2(amount - taxForAmount(amount, taxPercent));
}
/** Percentual total/cronograma/valor da comissão de uma venda, pela
 *  grade única da administradora (qualquer segmento). Sem código ou
 *  sem grade cadastrada: percent/amount null. */
function commissionCalc(sale) {
  const cfg = commissionConfigFor(sale.administradoraId);
  const cardTotal = round2(sale.value);
  const cardNet = sale.netCredit !== null && sale.netCredit !== undefined
    ? round2(sale.netCredit) : autoNetCredit(sale);
  const baseValue = cfg.base === 'liquida' ? cardNet : cardTotal;
  const schedule = sale.code ? (cfg.schedules[sale.code] || []) : [];
  const percent = schedule.length ? scheduleSum(schedule) : null;
  const amount = percent !== null && baseValue !== null
    ? round2(baseValue * percent / 100) : null;
  const taxPercent = cfg.taxPercent !== undefined && cfg.taxPercent !== null
    ? cfg.taxPercent : DEFAULT_TAX_PERCENT;
  return {
    baseType: cfg.base, periodicity: cfg.periodicity || 'mensal',
    baseValue, cardTotal, cardNet, percent,
    /* amount continua sendo a comissão BRUTA (compatibilidade);
       grossAmount/taxAmount/netAmount deixam a conta explícita. */
    amount, grossAmount: amount, taxPercent,
    taxAmount: taxForAmount(amount, taxPercent),
    netAmount: netForAmount(amount, taxPercent),
    schedule: [...schedule],
  };
}
/** Repasse do vendedor: percentual da comissão total que vai para ele,
 *  editável pelo gestor por vendedor. Em branco = 100%. */
function sellerSharePercent(sellerId) {
  const seller = db.sellers.find((x) => x.id === sellerId);
  const n = seller ? num(seller.commissionSharePercent) : null;
  return n !== null && n >= 0 && n <= 100 ? n : 100;
}
function sellerAmountFor(amount, sellerId) {
  if (amount === null || amount === undefined) return null;
  return round2(amount * sellerSharePercent(sellerId) / 100);
}
/** Parcelas de recebimento previstas a partir do cronograma. A última
 *  absorve o arredondamento p/ somar exatamente o total. */
function buildInstallments(calc, sellerId, saleDate, existing, frozenTaxPercent) {
  if (!calc.schedule || !calc.schedule.length || calc.amount === null) return [];
  const prev = new Map((existing || []).map((i) => [i.n, i]));
  const sellerTotal = sellerAmountFor(calc.amount, sellerId);
  const list = calc.schedule.map((percent, idx) => {
    const n = idx + 1;
    const old = prev.get(n);
    const frozen = old && (old.status === 'recebida' || old.status === 'paga');
    const gross = frozen ? old.amount : round2(calc.baseValue * percent / 100);
    /* Parcela recebida/paga: imposto/líquido congelados como foram
       recebidos; prevista usa o percentual vigente da grade. */
    const taxAmount = frozen && num(old.taxAmount) !== null
      ? round2(old.taxAmount)
      : taxForAmount(gross, frozen && frozenTaxPercent !== undefined
        ? frozenTaxPercent : calc.taxPercent);
    return {
      n, percent: frozen && num(old.percent) !== null ? old.percent : percent,
      amount: gross, grossAmount: gross,
      taxPercent: frozen && num(old.taxPercent) !== null ? old.taxPercent
        : (frozen && frozenTaxPercent !== undefined
          ? frozenTaxPercent : calc.taxPercent),
      taxAmount,
      netAmount: frozen && num(old.netAmount) !== null
        ? round2(old.netAmount) : round2(gross - taxAmount),
      sellerAmount: frozen ? old.sellerAmount
        : sellerAmountFor(round2(calc.baseValue * percent / 100), sellerId),
      /* Recebida/paga congela também percentual e vencimento da época;
         prevista segue a grade/periodicidade vigente. */
      dueDate: frozen && isDateStr(old.dueDate) ? old.dueDate
        : old && old.anticipated && isDateStr(old.dueDate) ? old.dueDate
        : commissionDueDate(saleDate, idx, calc.periodicity),
      dueMonth: (frozen && isDateStr(old.dueDate) ? old.dueDate
        : old && old.anticipated && isDateStr(old.dueDate) ? old.dueDate
        : commissionDueDate(saleDate, idx, calc.periodicity)).slice(0, 7),
      status: old ? old.status : 'prevista',
      receivedAt: old ? old.receivedAt || null : null,
      receivedBy: old ? old.receivedBy || null : null,
      paidAt: old ? old.paidAt || null : null,
      paidBy: old ? old.paidBy || null : null,
      anticipated: !!(old && old.anticipated),
      originalDueDate: old ? old.originalDueDate || null : null,
      originalDueMonth: old ? old.originalDueMonth || null : null,
      anticipationReason: old ? old.anticipationReason || '' : '',
      anticipatedAt: old ? old.anticipatedAt || null : null,
      anticipatedBy: old ? old.anticipatedBy || null : null,
    };
  });
  /* Parcelas antigas já recebidas/pagas fora do cronograma novo ficam. */
  for (const old of existing || []) {
    if ((old.status === 'recebida' || old.status === 'paga')
      && !list.some((i) => i.n === old.n)) list.push({ ...old });
  }
  list.sort((a, b) => a.n - b.n);
  const adjustable = list.filter((i) => i.status === 'prevista');
  if (adjustable.length) {
    const diff = round2(calc.amount - list.reduce((t, i) => t + (Number(i.amount) || 0), 0));
    const last = adjustable[adjustable.length - 1];
    /* Grade nova menor que o já recebido/pago: prevista nunca fica
       negativa (o total passa a ser o congelado + previstas >= 0). */
    last.amount = Math.max(0, round2(last.amount + diff));
    last.grossAmount = last.amount;
    /* Imposto das previstas fecha no total: a última prevista
       absorve o arredondamento; recebida/paga não se mexe. */
    for (const inst of adjustable) {
      inst.taxPercent = calc.taxPercent;
      inst.taxAmount = taxForAmount(inst.amount, calc.taxPercent);
      inst.netAmount = round2(inst.amount - inst.taxAmount);
    }
    /* Alvo é só o imposto das previstas (recebida/paga mantém o
       percentual da época em que o dinheiro entrou). */
    const previstasGross = adjustable.reduce((t, i) => t + (Number(i.amount) || 0), 0);
    const taxDiff = round2((taxForAmount(previstasGross, calc.taxPercent) || 0)
      - adjustable.reduce((t, i) => t + (Number(i.taxAmount) || 0), 0));
    last.taxAmount = round2(last.taxAmount + taxDiff);
    last.netAmount = round2(last.amount - last.taxAmount);
    if (sellerTotal !== null) {
      const sDiff = round2(sellerTotal
        - list.reduce((t, i) => t + (Number(i.sellerAmount) || 0), 0));
      last.sellerAmount = Math.max(0, round2((Number(last.sellerAmount) || 0) + sDiff));
    }
  }
  return list;
}
/** Status geral a partir das parcelas + totais somados delas. */
function syncCommissionFromInstallments(commission) {
  const list = Array.isArray(commission.installments) ? commission.installments : [];
  if (!list.length) return commission;
  commission.amount = round2(list.reduce((t, i) => t + (Number(i.amount) || 0), 0));
  commission.grossAmount = commission.amount;
  commission.taxAmount = list.some((i) => i.taxAmount === null || i.taxAmount === undefined)
    ? taxForAmount(commission.amount, commission.taxPercent)
    : round2(list.reduce((t, i) => t + (Number(i.taxAmount) || 0), 0));
  commission.netAmount = round2(commission.amount - (commission.taxAmount || 0));
  commission.sellerAmount = list.some((i) => i.sellerAmount === null || i.sellerAmount === undefined)
    ? null : round2(list.reduce((t, i) => t + (Number(i.sellerAmount) || 0), 0));
  if (commission.status === 'cancelada') return commission;
  const active = list.filter((i) => i.status !== 'cancelada');
  const receivedDates = active.filter((i) => i.receivedAt).map((i) => i.receivedAt).sort();
  commission.receivedAt = receivedDates[0] || null;
  if (active.length && active.every((i) => i.status === 'paga')) {
    commission.status = 'paga';
    commission.paidAt = active.map((i) => i.paidAt).filter(Boolean).sort().pop() || commission.paidAt;
  } else if (active.some((i) => i.status === 'recebida' || i.status === 'paga')) {
    commission.status = 'recebida';
    commission.paidAt = null;
  } else {
    commission.status = 'a_receber';
    commission.paidAt = null;
  }
  return commission;
}
/** Completa sellerPercent/sellerAmount e parcelas de comissão antiga
 *  (sem cronograma: parcela única no mês da venda, pelo status). */
function withSellerShare(commission) {
  if (num(commission.taxPercent) === null
    || commission.taxPercent < 0 || commission.taxPercent > 100) {
    commission.taxPercent = commissionConfigFor(commission.administradoraId).taxPercent;
  }
  if (!COMMISSION_PERIODICITIES.includes(commission.periodicity)) {
    commission.periodicity = commissionConfigFor(commission.administradoraId).periodicity;
  }
  if (commission.sellerPercent === undefined) {
    commission.sellerPercent = sellerSharePercent(commission.sellerId);
  }
  if (!Array.isArray(commission.installments) || !commission.installments.length) {
    if (commission.amount !== null && commission.amount !== undefined
      && commission.status !== 'cancelada') {
      const status = commission.status === 'paga' ? 'paga'
        : commission.status === 'recebida' ? 'recebida' : 'prevista';
      commission.installments = [{
        n: 1, percent: commission.percent ?? null, amount: commission.amount,
        grossAmount: commission.amount, taxPercent: commission.taxPercent,
        taxAmount: taxForAmount(commission.amount, commission.taxPercent),
        netAmount: netForAmount(commission.amount, commission.taxPercent),
        sellerAmount: commission.sellerAmount ?? sellerAmountFor(commission.amount, commission.sellerId),
        dueDate: commissionDueDate(commission.saleDate || commission.month, 0, commission.periodicity),
        dueMonth: commissionDueDate(commission.saleDate || commission.month, 0, commission.periodicity).slice(0, 7),
        status,
        receivedAt: commission.receivedAt || null, receivedBy: commission.receivedBy || null,
        paidAt: commission.paidAt || null, paidBy: commission.paidBy || null,
        anticipated: false, originalDueDate: null, originalDueMonth: null,
        anticipationReason: '', anticipatedAt: null, anticipatedBy: null,
      }];
    } else if (!Array.isArray(commission.installments)) {
      commission.installments = [];
    }
  }
  for (const inst of commission.installments || []) {
    if (!isDateStr(inst.dueDate)) {
      inst.dueDate = inst.anticipated && isMonthStr(inst.dueMonth)
        ? `${inst.dueMonth}-01`
        : commissionDueDate(commission.saleDate || commission.month,
          Math.max(0, (Number(inst.n) || 1) - 1), commission.periodicity);
    }
    inst.dueMonth = inst.dueDate.slice(0, 7);
    if (inst.originalDueDate === undefined) inst.originalDueDate = null;
    /* Comissão antiga sem imposto gravado: materializa bruta/
       desconto/líquida pelo percentual da comissão (padrão 6%).
       Depois de gravado, recebida/paga fica congelada. */
    if (inst.amount !== null && inst.amount !== undefined) {
      inst.grossAmount = inst.amount;
      if (num(inst.taxPercent) === null) inst.taxPercent = commission.taxPercent;
      if (num(inst.taxAmount) === null) {
        inst.taxAmount = taxForAmount(inst.amount, inst.taxPercent);
      }
      if (num(inst.netAmount) === null) {
        inst.netAmount = round2(inst.amount - inst.taxAmount);
      }
    }
  }
  if ((commission.installments || []).length) {
    const keepStatus = commission.status;
    const keepReceivedAt = commission.receivedAt;
    const keepPaidAt = commission.paidAt;
    syncCommissionFromInstallments(commission);
    /* Materializar imposto não muda situação nem datas. */
    commission.status = keepStatus;
    commission.receivedAt = keepReceivedAt;
    commission.paidAt = keepPaidAt;
  } else if (commission.amount !== null && commission.amount !== undefined) {
    commission.grossAmount = commission.amount;
    if (num(commission.taxAmount) === null) {
      commission.taxAmount = taxForAmount(commission.amount, commission.taxPercent);
    }
    if (num(commission.netAmount) === null) {
      commission.netAmount = round2(commission.amount - commission.taxAmount);
    }
  }
  if (commission.sellerAmount === undefined || commission.sellerAmount === null) {
    commission.sellerAmount = sellerAmountFor(commission.amount, commission.sellerId);
  }
  return commission;
}
function commissionSnapshot(sale) {
  const lead = db.leads.find((l) => l.id === sale.leadId);
  const adm = db.administradoras.find((a) => a.id === sale.administradoraId);
  const seller = db.sellers.find((s) => s.id === sale.sellerId);
  return {
    leadId: sale.leadId, sellerId: sale.sellerId,
    teamId: seller ? seller.teamId : null,
    administradoraId: sale.administradoraId,
    administradoraName: adm ? adm.name : '',
    clientName: lead ? lead.name : '',
    code: sale.code || null, group: sale.group || '', quota: sale.quota || '',
    segment: sale.segment, saleDate: sale.date || '',
    month: str(sale.date).slice(0, 7),
  };
}
/** Aplica calc+parcelas numa comissão (nova ou recalculada), respeitando
 *  ajuste manual do gestor e parcelas já recebidas/pagas. */
function applyCommissionCalc(commission, sale) {
  const calc = commissionCalc(sale);
  const allFrozen = Array.isArray(commission.installments)
    && commission.installments.length > 0
    && commission.installments.every((i) => i.status === 'recebida' || i.status === 'paga');
  const prevTaxPercent = commission.taxPercent;
  const frozenHead = allFrozen ? {
    percent: commission.percent, baseType: commission.baseType,
    baseValue: commission.baseValue, schedule: commission.schedule,
    periodicity: commission.periodicity, taxPercent: commission.taxPercent,
    grossAmount: commission.grossAmount, taxAmount: commission.taxAmount,
    netAmount: commission.netAmount,
  } : null;
  Object.assign(commission, commissionSnapshot(sale), calc);
  if (frozenHead) Object.assign(commission, frozenHead);
  commission.sellerPercent = sellerSharePercent(commission.sellerId);
  commission.installments = buildInstallments(
    calc, commission.sellerId, sale.date || commission.saleDate || commission.month,
    commission.installments, prevTaxPercent);
  if (commission.manualAmount && commission.manualAmountValue !== undefined
    && commission.installments.length) {
    scaleInstallmentsToTotal(commission, commission.manualAmountValue,
      commission.manualSellerAmount && commission.manualSellerAmountValue !== undefined
        ? commission.manualSellerAmountValue : undefined);
  } else if (commission.installments.length) {
    syncCommissionFromInstallments(commission);
  } else {
    commission.sellerAmount = sellerAmountFor(commission.amount, commission.sellerId);
    commission.grossAmount = commission.amount;
    commission.taxAmount = taxForAmount(commission.amount, commission.taxPercent);
    commission.netAmount = netForAmount(commission.amount, commission.taxPercent);
  }
  return commission;
}
/** Ajuste manual: parcelas recebidas/pagas congeladas; o restante do
 *  novo total é distribuído proporcionalmente nas demais. */
function scaleInstallmentsToTotal(commission, newTotal, newSellerTotal) {
  const list = commission.installments || [];
  if (!list.length) {
    commission.amount = newTotal;
    commission.grossAmount = newTotal;
    commission.taxAmount = taxForAmount(newTotal, commission.taxPercent);
    commission.netAmount = netForAmount(newTotal, commission.taxPercent);
    commission.sellerAmount = newSellerTotal !== undefined ? newSellerTotal
      : sellerAmountFor(newTotal, commission.sellerId);
    return commission;
  }
  const frozen = list.filter((i) => i.status === 'paga');
  const flexible = list.filter((i) => i.status !== 'paga' && i.status !== 'cancelada');
  const frozenAmount = frozen.reduce((t, i) => t + (Number(i.amount) || 0), 0);
  const frozenSeller = frozen.reduce((t, i) => t + (Number(i.sellerAmount) || 0), 0);
  const targetSeller = newSellerTotal !== undefined ? newSellerTotal
    : sellerAmountFor(newTotal, commission.sellerId);
  const flexBase = flexible.reduce((t, i) => t + (Number(i.amount) || 0), 0);
  const flexSellerBase = flexible.reduce((t, i) => t + (Number(i.sellerAmount) || 0), 0);
  flexible.forEach((inst, idx) => {
    const last = idx === flexible.length - 1;
    if (last) {
      inst.amount = round2(newTotal - frozenAmount
        - flexible.slice(0, -1).reduce((t, i) => t + i.amount, 0));
      inst.sellerAmount = targetSeller === null ? null : round2(targetSeller - frozenSeller
        - flexible.slice(0, -1).reduce((t, i) => t + (Number(i.sellerAmount) || 0), 0));
    } else {
      inst.amount = flexBase > 0
        ? round2((newTotal - frozenAmount) * (Number(inst.amount) || 0) / flexBase)
        : round2((newTotal - frozenAmount) / flexible.length);
      inst.sellerAmount = targetSeller === null ? null : (flexSellerBase > 0
        ? round2((targetSeller - frozenSeller) * (Number(inst.sellerAmount) || 0) / flexSellerBase)
        : round2((targetSeller - frozenSeller) / flexible.length));
    }
  });
  /* Imposto do ajuste manual: total bruto novo x percentual,
     distribuído nas parcelas não pagas (paga fica congelada). */
  if (flexible.length) {
    const flexibleGross = flexible.reduce((t, i) => t + (Number(i.amount) || 0), 0);
    const targetTax = taxForAmount(flexibleGross, commission.taxPercent) || 0;
    const frozenTax = 0;
    flexible.forEach((inst, idx) => {
      inst.grossAmount = inst.amount;
      inst.taxPercent = commission.taxPercent;
      inst.taxAmount = idx === flexible.length - 1
        ? round2(targetTax - frozenTax
          - flexible.slice(0, -1).reduce((t, i) => t + (Number(i.taxAmount) || 0), 0))
        : taxForAmount(inst.amount, commission.taxPercent);
      inst.netAmount = round2(inst.amount - inst.taxAmount);
    });
  }
  return syncCommissionFromInstallments(commission);
}
/** Nasce na aprovação do administrativo. Idempotente por venda ativa. */
function createCommissionForSale(sale, atIso) {
  if (!sale || sale.isTest) return null;
  if (!Array.isArray(db.commissions)) db.commissions = [];
  const active = db.commissions.find((c) => c.saleId === sale.id && c.status !== 'cancelada' && !c.isAdjustment);
  if (active) return active;
  const commission = {
    id: uid(), saleId: sale.id,
    status: 'a_receber',
    createdAt: atIso || nowIso(),
    receivedAt: null, receivedBy: null,
    paidAt: null, paidBy: null,
    cancelledAt: null, cancelReason: '',
    manualAmount: false, manualSellerAmount: false, adjustments: [],
    installments: [],
    updatedAt: nowIso(),
  };
  applyCommissionCalc(commission, sale);
  db.commissions.push(commission);
  return commission;
}
/** Venda devolvida ou aprovada editada: cancela com motivo, sem apagar o
 *  histórico (parcelas pagas e datas ficam registradas). */
function cancelCommissionForSale(sale, reason) {
  if (!sale || sale.isTest || !Array.isArray(db.commissions)) return null;
  const actives = db.commissions.filter((c) => c.saleId === sale.id && c.status !== 'cancelada');
  if (!actives.length) return null;
  for (const active of actives) {
    withSellerShare(active);
    for (const inst of active.installments || []) {
      if (inst.status === 'prevista' || inst.status === 'recebida') inst.status = 'cancelada';
    }
    active.status = 'cancelada';
    active.cancelledAt = nowIso();
    active.cancelReason = capStr(reason, 2000, 'Motivo do cancelamento')
      || 'Venda deixou de estar aprovada.';
    active.updatedAt = nowIso();
  }
  return actives.find((c) => !c.isAdjustment) || actives[0];
}
/** Grade/base mudou: recalcula parcelas previstas de venda aprovada;
 *  recebida/paga fica congelada. */
function recalcPendingCommissions() {
  let changed = 0;
  for (const commission of db.commissions || []) {
    if (commission.status === 'cancelada' || commission.status === 'paga'
      || commission.isAdjustment) continue;
    const sale = db.sales.find((s) => s.id === commission.saleId);
    if (!sale || sale.isTest || sale.status !== 'aprovada') continue;
    withSellerShare(commission);
    const before = JSON.stringify([commission.percent, commission.amount,
      commission.baseType, commission.baseValue, commission.code,
      commission.taxPercent, commission.taxAmount, commission.netAmount,
      commission.sellerAmount, commission.installments]);
    applyCommissionCalc(commission, sale);
    commission.updatedAt = nowIso();
    const after = JSON.stringify([commission.percent, commission.amount,
      commission.baseType, commission.baseValue, commission.code,
      commission.taxPercent, commission.taxAmount, commission.netAmount,
      commission.sellerAmount, commission.installments]);
    if (before !== after) changed += 1;
  }
  return changed;
}
/** Vendas aprovadas de antes do módulo ganham a comissão. Só quem não
 *  tem registro nenhum. Comissões antigas ganham parcela única. */
function backfillCommissions() {
  if (!Array.isArray(db.commissions)) db.commissions = [];
  for (const sale of db.sales || []) {
    if (!sale || sale.isTest || sale.status !== 'aprovada') continue;
    if (db.commissions.some((c) => c.saleId === sale.id)) continue;
    createCommissionForSale(sale, (sale.review && sale.review.at) || sale.updatedAt);
  }
  for (const commission of db.commissions || []) withSellerShare(commission);
}

// ------------------------------------------------------------ estado / KPIs
const levelOf = (total) => (total >= 3000000 ? 'Diamante'
  : total >= 1500000 ? 'Ouro' : total >= 500000 ? 'Prata' : 'Bronze');
const pct = (part, goal) => (goal > 0 ? Math.round((part / goal) * 1000) / 10 : 0);
/* Data (YYYY-MM-DD) de um instante ISO no fuso de São Paulo; data pura
   (YYYY-MM-DD) volta como está. Indicadores usam a data real de captação. */
function dateInSP(value) {
  const text = str(value);
  if (!text) return '';
  if (isDateStr(text)) return text;
  const d = new Date(text);
  if (Number.isNaN(d.getTime())) return '';
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: 'America/Sao_Paulo', year: 'numeric', month: '2-digit', day: '2-digit',
  }).format(d);
}
const monthInSP = (value) => dateInSP(value).slice(0, 7);
/* Segunda-feira da semana de uma data YYYY-MM-DD. */
function weekStartMonday(dateStr) {
  const d = new Date(`${dateStr}T12:00:00Z`);
  const dow = d.getUTCDay(); // 0=domingo … 6=sábado
  return addDays(dateStr, dow === 0 ? -6 : 1 - dow);
}

function approvedIn(month) {
  return db.sales.filter((s) => s.status === 'aprovada' && s.date && s.date.startsWith(month));
}
function totalsBySeller(sales) {
  const map = new Map();
  for (const sale of sales) {
    const t = map.get(sale.sellerId) || { total: 0, count: 0, testTotal: 0, testCount: 0 };
    t.total += numOr(sale.value, 0);
    t.count += 1;
    if (sale.isTest) { t.testTotal += numOr(sale.value, 0); t.testCount += 1; }
    map.set(sale.sellerId, t);
  }
  return map;
}

/* ---------- Comemoração ao vivo (SSE) ----------
 * Venda real aprovada (e venda de teste do gestor) gera um evento que
 * todos os usuários com o CRM aberto recebem na hora via Server-Sent
 * Events: conexão HTTP comum, zero dependências, leve no Render
 * gratuito (heartbeat de 25 s segura o proxy) e reconexão automática
 * do navegador com Last-Event-ID. O evento leva SÓ nome e foto
 * cadastrada do vendedor, valor e equipe (+ tipo/detalhe do
 * ranking) — nunca cliente/CPF.
 * Cursor: /api/state entrega live.celebrationSeq; ao conectar, o
 * cliente pede só eventos depois dele, então atualizar a página não
 * repete festa antiga. A aba que registrou/aprovou é excluída do
 * broadcast (ela já comemora localmente) — sem duplicar. */
const BRL_FMT = new Intl.NumberFormat('pt-BR', { style: 'currency', currency: 'BRL' });
const fmtMoney = (v) => BRL_FMT.format(numOr(v, 0));
const liveClients = new Set(); // {res, userId, tab, tokenHash}
function celebrationSnapshot(month) {
  const approved = approvedIn(month);
  const bySeller = totalsBySeller(approved);
  const byTeam = new Map();
  for (const team of db.teams) {
    let total = 0;
    for (const seller of db.sellers.filter((x) => x.teamId === team.id)) {
      total += (bySeller.get(seller.id) || {}).total || 0;
    }
    byTeam.set(team.id, total);
  }
  return {
    bySeller, byTeam,
    approvedTotal: approved.reduce((sum, x) => sum + numOr(x.value, 0), 0),
  };
}
function celebrationKind(before, sale) {
  const month = str(sale.date).slice(0, 7) || todaySP().slice(0, 7);
  const after = celebrationSnapshot(month);
  const seller = db.sellers.find((x) => x.id === sale.sellerId) || null;
  const team = seller && seller.teamId
    ? db.teams.find((x) => x.id === seller.teamId) || null : null;
  const sellerName = seller ? seller.name : 'Vendedor';
  const rankOf = (snap) => db.sellers
    .map((x) => ({ id: x.id, total: (snap.bySeller.get(x.id) || {}).total || 0 }))
    .sort((a, b) => b.total - a.total);
  const bRank = rankOf(before); const aRank = rankOf(after);
  /* Corrida da Meta: posição = % da meta (valor desempata), igual à
     pista no frontend. Ultrapassagem = vendedor ou equipe sobe de
     posição com esta venda aprovada — decide o som de carro passando. */
  const racePosOf = (rows, id) => {
    const ordered = rows.slice().sort((a, b) =>
      ((b.goal > 0 ? (b.total / b.goal) * 100 : -1)
        - (a.goal > 0 ? (a.total / a.goal) * 100 : -1)) || (b.total - a.total));
    const idx = ordered.findIndex((x) => x.id === id);
    return idx < 0 ? null : idx + 1;
  };
  const sellerRaceRows = (snap) => db.sellers
    .filter((x) => x.active || ((snap.bySeller.get(x.id) || {}).total || 0) > 0)
    .map((x) => ({ id: x.id, total: (snap.bySeller.get(x.id) || {}).total || 0, goal: numOr(x.goal, 0) }));
  const teamRaceRows = (snap) => db.teams.map((t) => {
    const members = db.sellers.filter((x) => x.teamId === t.id);
    return {
      id: t.id, total: snap.byTeam.get(t.id) || 0,
      goal: t.goal > 0 ? t.goal : members.reduce((sum, m) => sum + numOr(m.goal, 0), 0),
    };
  });
  const raceBefore = racePosOf(sellerRaceRows(before), sale.sellerId);
  const raceAfter = racePosOf(sellerRaceRows(after), sale.sellerId);
  const teamRaceBefore = team ? racePosOf(teamRaceRows(before), team.id) : null;
  const teamRaceAfter = team ? racePosOf(teamRaceRows(after), team.id) : null;
  const overtook = !!((raceBefore && raceAfter && raceAfter < raceBefore)
    || (teamRaceBefore && teamRaceAfter && teamRaceAfter < teamRaceBefore));
  /* Som da Corrida: meta/1º lugar = largada completa; venda com
     ultrapassagem = carro passando; venda comum = arrancada curta. */
  const race = (kind) => ({
    raceSound: kind !== 'sale' ? 'start' : (overtook ? 'pass' : 'launch'),
    overtook, racePosition: raceAfter,
  });
  const wasFirst = bRank[0] && bRank[0].id === sale.sellerId && bRank[0].total > 0;
  const isFirst = aRank[0] && aRank[0].id === sale.sellerId && aRank[0].total > 0;
  const aSellerTotal = (after.bySeller.get(sale.sellerId) || {}).total || 0;
  const bSellerTotal = (before.bySeller.get(sale.sellerId) || {}).total || 0;
  if (isFirst && !wasFirst) {
    return { kind: 'first', ...race('first'), detail: `${sellerName} assumiu o 1º lugar do ciclo com ${fmtMoney(aSellerTotal)} vendidos!` };
  }
  const goal = db.settings.companyGoal;
  if (goal > 0 && before.approvedTotal < goal && after.approvedTotal >= goal) {
    return { kind: 'goal', ...race('goal'), detail: `A meta da empresa de ${fmtMoney(goal)} foi batida: ${fmtMoney(after.approvedTotal)} vendidos no mês!` };
  }
  if (seller && seller.goal > 0 && bSellerTotal < seller.goal && aSellerTotal >= seller.goal) {
    return { kind: 'goal', ...race('goal'), detail: `${sellerName} bateu a meta individual de ${fmtMoney(seller.goal)} (${pct(aSellerTotal, seller.goal).toLocaleString('pt-BR', { maximumFractionDigits: 1 })}%)!` };
  }
  if (team) {
    const teamRankOf = (snap) => db.teams
      .map((x) => ({ id: x.id, total: snap.byTeam.get(x.id) || 0 }))
      .sort((a, b) => b.total - a.total);
    const bTeams = teamRankOf(before); const aTeams = teamRankOf(after);
    const aTeamTotal = after.byTeam.get(team.id) || 0;
    const bTeamTotal = before.byTeam.get(team.id) || 0;
    if (aTeams[0] && aTeams[0].id === team.id && aTeams[0].total > 0
        && !(bTeams[0] && bTeams[0].id === team.id && bTeams[0].total > 0)) {
      return { kind: 'team', ...race('team'), detail: `A equipe ${team.name} assumiu o 1º lugar entre as equipes com ${fmtMoney(aTeamTotal)}!` };
    }
    const members = db.sellers.filter((x) => x.teamId === team.id);
    const teamGoal = team.goal > 0 ? team.goal
      : members.reduce((sum, m) => sum + numOr(m.goal, 0), 0);
    if (teamGoal > 0 && bTeamTotal < teamGoal && aTeamTotal >= teamGoal) {
      return { kind: 'goal', ...race('goal'), detail: `A equipe ${team.name} bateu a meta de ${fmtMoney(teamGoal)} (${pct(aTeamTotal, teamGoal).toLocaleString('pt-BR', { maximumFractionDigits: 1 })}%)!` };
    }
  }
  return { kind: 'sale', ...race('sale'), detail: overtook && raceAfter
    ? `🏎️ Ultrapassagem na Corrida da Meta: ${sellerName} agora é o ${raceAfter}º da pista!` : '' };
}
const publicCelebration = (e) => {
  /* Foto real cadastrada do vendedor p/ o cartão da festa (pedido do
     Flavio em 2026-12-13): resolvida na hora a partir do cadastro,
     sem guardar a imagem dentro do evento (o banco não incha e a
     foto é sempre a atual). A foto já vai no /api/state p/ todos os
     logados (ranking); nunca cliente/CPF. Sem foto: null e o cartão
     mostra as iniciais elegantes. */
  const seller = e.sellerId
    ? db.sellers.find((x) => x.id === e.sellerId) || null : null;
  return {
    id: e.id, kind: e.kind, detail: e.detail, sellerName: e.sellerName,
    sellerId: e.sellerId || null,
    sellerPhoto: seller && seller.photo ? seller.photo : null,
    teamName: e.teamName, value: e.value, isTest: !!e.isTest, at: e.at,
    raceSound: e.raceSound || (e.kind === 'sale' ? 'launch' : 'start'),
    overtook: !!e.overtook, racePosition: e.racePosition || null,
  };
};
function recordCelebration(sale, before, originTab) {
  const seller = db.sellers.find((x) => x.id === sale.sellerId) || null;
  const team = seller && seller.teamId
    ? db.teams.find((x) => x.id === seller.teamId) || null : null;
  const { kind, detail, raceSound, overtook, racePosition } = celebrationKind(before, sale);
  db.celebrationSeq += 1;
  const event = {
    id: db.celebrationSeq, kind, detail, raceSound, overtook, racePosition,
    sellerId: sale.sellerId || null,
    sellerName: seller ? seller.name : 'Vendedor',
    teamName: team ? team.name : '',
    value: numOr(sale.value, 0), isTest: !!sale.isTest,
    at: nowIso(), originTab: originTab || '',
  };
  db.celebrations.push(event);
  if (db.celebrations.length > 50) db.celebrations = db.celebrations.slice(-50);
  return event;
}
function broadcastCelebration(event) {
  const frame = `id: ${event.id}\nevent: celebration\ndata: ${JSON.stringify(publicCelebration(event))}\n\n`;
  for (const client of [...liveClients]) {
    if (event.originTab && client.tab === event.originTab) continue; // já comemorou local
    try { client.res.write(frame); } catch { liveClients.delete(client); }
  }
}
const originTabOf = (req) => str(req.headers['x-crm-tab']).slice(0, 80);

function buildState(user, month) {
  // Vendedor: só os próprios; sellerId null (sem dono) fica invisível para ele.
  const mine = (sellerId) => !isVendedor(user) || (!!user.sellerId && !!sellerId && sellerId === user.sellerId);
  const leads = db.leads.filter((l) => mine(l.sellerId));
  const sales = db.sales.filter((s) => mine(s.sellerId));
  const surveys = db.surveys.filter((s) => mine(s.sellerId));
  const activities = db.activities.filter((a) => mine(a.sellerId));
  const visibleLeadIds = new Set(leads.map((l) => l.id));
  const documents = (db.documents || [])
    .filter((d) => visibleLeadIds.has(d.leadId)).map(publicDocument);
  /* Comissões e Borderô: SÓ do gestor (decisão do Flavio em
   * 2026-12-12). Administrativo e vendedor não recebem comissão,
   * grade, repasse, parcelas nem ranking de comissão no estado;
   * a comissão continua nascendo internamente na aprovação. */
  const commissions = isGestor(user)
    ? (db.commissions || []).map((c) => withSellerShare(c)) : [];
  const commissionSettings = isGestor(user)
    ? normalizeCommissionSettings(db.commissionSettings) : null;

  // Dashboard e ranking são da empresa toda (competição transparente);
  // listas, funil, retornos e fila respeitam a visibilidade do usuário.
  const approved = approvedIn(month);
  const approvedTotal = approved.reduce((sum, s) => sum + numOr(s.value, 0), 0);
  const goal = db.settings.companyGoal;
  const pending = sales.filter((s) => s.status === 'aguardando');
  const preCheckPending = sales
    .filter((s) => s.preCheckPending && s.status !== 'devolvida')
    .map((s) => s.id);

  /* Indicadores de produção (modelados do Áurea, sem copiar): empresa toda,
     como dashboard/ranking. Venda de teste NÃO entra em conversão/ticket —
     indicador de gestão tem que ser resultado real. Conversão do mês =
     vendas reais aprovadas no mês ÷ leads captados no mês. */
  const approvedReal = approved.filter((s) => !s.isTest);
  const approvedRealTotal = approvedReal.reduce((sum, s) => sum + numOr(s.value, 0), 0);
  const leadsInMonth = db.leads.filter((l) => monthInSP(l.createdAt) === month);
  const indicators = {
    leadsInMonth: leadsInMonth.length,
    leadsTotal: db.leads.length,
    salesInMonth: approvedReal.length,
    salesTotalInMonth: approvedRealTotal,
    conversionPct: leadsInMonth.length
      ? Math.round((approvedReal.length / leadsInMonth.length) * 1000) / 10 : null,
    ticketAverage: approvedReal.length
      ? Math.round((approvedRealTotal / approvedReal.length) * 100) / 100 : 0,
  };
  /* Evolução de leads por semana: últimas 8 semanas (segunda a domingo)
     até hoje, ou até o fim do mês selecionado quando ele não é o atual. */
  const leadsWeekly = (() => {
    const today = todaySP();
    const monthEnd = addDays(`${shiftMonth(month, 1)}-01`, -1);
    const reference = month === today.slice(0, 7) ? today : monthEnd;
    const lastStart = weekStartMonday(reference);
    return Array.from({ length: 8 }, (_, i) => {
      const start = addDays(lastStart, (i - 7) * 7);
      const end = addDays(start, 6);
      return {
        start, end,
        count: db.leads.filter((l) => {
          const day = dateInSP(l.createdAt);
          return day >= start && day <= end;
        }).length,
      };
    });
  })();
  /* Rankings de atividade do mês por vendedor: agendamentos = reuniões
     registradas nas atividades dos leads; visitas = visitas; conversão = vendas reais
     aprovadas ÷ leads captados do vendedor no mês. Sem CPF, sem dado
     pessoal — só nome, equipe e contagens. */
  const activityRankings = (() => {
    const actsInMonth = db.activities.filter((a) => str(a.date).startsWith(month));
    const rows = db.sellers
      .filter((seller) => seller.active
        || actsInMonth.some((a) => a.sellerId === seller.id)
        || leadsInMonth.some((l) => l.sellerId === seller.id)
        || approvedReal.some((s) => s.sellerId === seller.id))
      .map((seller) => {
        const mineActs = actsInMonth.filter((a) => a.sellerId === seller.id);
        const sellerLeads = leadsInMonth.filter((l) => l.sellerId === seller.id).length;
        const sellerSales = approvedReal.filter((s) => s.sellerId === seller.id).length;
        return {
          sellerId: seller.id, name: seller.name, teamId: seller.teamId,
          appointments: mineActs.filter((a) => a.type === 'reuniao').length,
          visits: mineActs.filter((a) => a.type === 'visita').length,
          calls: mineActs.filter((a) => a.type === 'ligacao').length,
          whatsapps: mineActs.filter((a) => a.type === 'whatsapp').length,
          activities: mineActs.length,
          leads: sellerLeads, sales: sellerSales,
          conversionPct: sellerLeads
            ? Math.round((sellerSales / sellerLeads) * 1000) / 10 : null,
        };
      });
    const byName = (a, b) => String(a.name).localeCompare(String(b.name), 'pt-BR');
    return {
      appointments: rows.slice().sort((a, b) =>
        b.appointments - a.appointments || b.visits - a.visits
        || b.activities - a.activities || byName(a, b)),
      visits: rows.slice().sort((a, b) =>
        b.visits - a.visits || b.appointments - a.appointments
        || b.activities - a.activities || byName(a, b)),
      conversion: rows.slice().sort((a, b) =>
        (b.conversionPct == null ? -1 : b.conversionPct)
          - (a.conversionPct == null ? -1 : a.conversionPct)
        || b.sales - a.sales || b.leads - a.leads || byName(a, b)),
    };
  })();

  const funnel = STAGES.map((stage) => {
    const inStage = leads.filter((l) => l.stage === stage);
    return { stage, count: inStage.length, credit: inStage.reduce((sum, l) => sum + numOr(l.credit, 0), 0) };
  });

  const leadNames = new Map(db.leads.map((l) => [l.id, l.name]));
  const leadName = (id) => leadNames.get(id) || 'cliente';
  const recent = [
    ...leads.map((l) => ({ type: 'lead', label: `Novo lead: ${l.name}`, at: l.createdAt })),
    ...sales.map((s) => ({
      type: 'sale',
      label: s.isTest
        ? `🧪 Venda de teste (aprovada) — ${s.clientName || 'Cliente de teste'}`
        : `Venda ${s.status} — ${leadName(s.leadId)}`,
      at: (s.review && s.review.at) || s.createdAt,
    })),
    ...activities.map((a) => ({ type: 'activity', label: `${a.type}: ${a.description}`, at: a.createdAt })),
  ].sort((a, b) => String(b.at).localeCompare(String(a.at))).slice(0, 10);

  const cur = totalsBySeller(approved);
  const prev = totalsBySeller(approvedIn(shiftMonth(month, -1)));
  const ranking = db.sellers
    .filter((s) => s.active || (cur.get(s.id) || {}).count > 0)
    .map((seller) => {
      const t = cur.get(seller.id) || { total: 0, count: 0, testTotal: 0, testCount: 0 };
      const p = prev.get(seller.id) || { total: 0, count: 0 };
      return {
        sellerId: seller.id, name: seller.name, teamId: seller.teamId,
        total: t.total, count: t.count, quotas: t.count,
        testTotal: t.testTotal || 0, testCount: t.testCount || 0,
        goal: seller.goal, goalPct: pct(t.total, seller.goal),
        level: levelOf(t.total),
        growthPct: p.total > 0 ? Math.round(((t.total - p.total) / p.total) * 1000) / 10 : null,
      };
    })
    .sort((a, b) => b.total - a.total || b.count - a.count);

  const teamRanking = db.teams.map((team) => {
    const members = db.sellers.filter((s) => s.teamId === team.id);
    let total = 0; let count = 0; let testTotal = 0; let testCount = 0;
    let bestSellerId = null; let bestTotal = -1;
    for (const member of members) {
      const t = cur.get(member.id) || { total: 0, count: 0 };
      total += t.total; count += t.count;
      testTotal += t.testTotal || 0; testCount += t.testCount || 0;
      if (t.total > bestTotal) { bestTotal = t.total; bestSellerId = member.id; }
    }
    const teamGoal = team.goal > 0 ? team.goal
      : members.reduce((sum, m) => sum + numOr(m.goal, 0), 0);
    return {
      teamId: team.id, name: team.name, total, count, quotas: count, testTotal, testCount,
      goal: teamGoal, goalPct: pct(total, teamGoal),
      bestSellerId: members.length ? bestSellerId : null,
    };
  }).sort((a, b) => b.total - a.total);

  const charts = {
    bySeller: ranking.map((r) => ({ name: r.name, total: r.total })),
    byTeam: teamRanking.map((t) => ({ name: t.name, total: t.total })),
    bySegment: SEGMENTS.map((segment) => {
      const inSegment = approved.filter((s) => s.segment === segment);
      return {
        segment,
        total: inSegment.reduce((sum, s) => sum + numOr(s.value, 0), 0),
        count: inSegment.length,
      };
    }),
    evolution: Array.from({ length: 6 }, (_, i) => {
      const m = shiftMonth(month, i - 5);
      const real = approvedIn(m).filter((s) => !s.isTest);
      return {
        month: m,
        /* Total da evolução é produção real: venda de teste fora,
           consistente com count e ticketAverage logo abaixo. */
        total: real.reduce((sum, s) => sum + numOr(s.value, 0), 0),
        count: real.length,
        ticketAverage: real.length
          ? Math.round((real.reduce((sum, s) => sum + numOr(s.value, 0), 0) / real.length) * 100) / 100
          : 0,
      };
    }),
    leadsWeekly,
  };

  const today = todaySP();
  const in7 = addDays(today, 7);
  const open = leads.filter((l) => l.stage !== 'fechado_ganho' && l.stage !== 'fechado_perdido');
  const followUps = {
    overdue: open.filter((l) => l.nextContact && l.nextContact < today).map((l) => l.id),
    today: open.filter((l) => l.nextContact === today).map((l) => l.id),
    next7: open.filter((l) => l.nextContact && l.nextContact > today && l.nextContact <= in7).map((l) => l.id),
    noDate: open.filter((l) => !l.nextContact).map((l) => l.id),
  };

  return {
    user: publicUser(user),
    month,
    settings: db.settings,
    administradoras: db.administradoras,
    // users[] sem foto de quem tem sellerId (já vai em sellers[]); o logado
    // mantém a foto em `user` acima.
    users: isGestor(user)
      ? db.users.map((u) => publicUser(u, { omitPhoto: !!u.sellerId }))
      : [publicUser(user, { omitPhoto: !!user.sellerId })],
    /* E-mail/telefone dos vendedores: só o gestor recebe. Administrativo
       e vendedor veem nome/equipe/meta/foto p/ ranking e filtros. */
    sellers: isGestor(user) ? db.sellers
      : db.sellers.map((seller) => {
        const { email, phone, commissionSharePercent, ...rest } = seller;
        /* Repasse de comissão é só do gestor: nem o próprio vendedor
         * recebe o percentual no estado. */
        return rest;
      }),
    teams: db.teams,
    leads, sales, surveys, activities, documents,
    commissions, commissionSettings,
    dashboard: {
      approvedTotal, approvedCount: approved.length, quotas: approved.length,
      testCount: approved.filter((s) => s.isTest).length,
      testTotal: approved.filter((s) => s.isTest).reduce((sum, s) => sum + numOr(s.value, 0), 0),
      goal, goalPct: pct(approvedTotal, goal),
      pendingCount: pending.length, preCheckPending, funnel, recent,
      indicators,
    },
    ranking, teamRanking, activityRankings, charts, followUps,
    live: { celebrationSeq: db.celebrationSeq || 0 },
    reviewQueue: pending.map((s) => s.id),
  };
}

// -------------------------------------------------------------------- rotas
function findOr404(list, id, label) {
  const item = list.find((x) => x.id === id);
  if (!item) throw notFound(`${label} não encontrado(a).`);
  return item;
}
function validateNewAccount(body, { requireRoleField = false } = {}) {
  const name = capStr(body.name, 160, 'Nome');
  const email = capStr(body.email, 254, 'E-mail').toLowerCase();
  const password = typeof body.password === 'string' ? body.password : '';
  if (!name) throw bad('Informe o nome.');
  if (!validEmail(email)) throw bad('Informe um e-mail válido.');
  validateNewPassword(password);
  if (db.users.some((u) => u.email === email)) throw new HttpError(409, 'Já existe um acesso com este e-mail.');
  let role = 'gestor';
  if (requireRoleField) role = enumOr(body.role, ROLES, null, 'Perfil');
  if (!role) throw bad('Informe o perfil (gestor, administrativo ou vendedor).');
  const sellerId = str(body.sellerId) || null;
  assertSellerLink(role, sellerId, null);
  return { name, email, password, role, sellerId };
}

/** Vendedor exige sellerId; um cadastro de vendedor só pode ter um acesso. */
function assertSellerLink(role, sellerId, exceptUserId) {
  if (role === 'vendedor' && !sellerId) {
    throw bad(db.sellers.length
      ? 'Selecione o vendedor vinculado para continuar.'
      : 'Ainda não há vendedor cadastrado. Cadastre o vendedor na aba Equipe antes de criar o acesso dele.');
  }
  if (!sellerId) return;
  if (!db.sellers.some((s) => s.id === sellerId)) throw bad('Vendedor não encontrado.');
  if (db.users.some((u) => u.id !== exceptUserId && u.sellerId === sellerId)) {
    throw new HttpError(409, 'Este vendedor já tem um acesso vinculado. Cada vendedor só pode ter um login.');
  }
}

const routes = [];
function route(method, pattern, handler) {
  const keys = [];
  const regex = new RegExp(`^${pattern.replace(/:[^/]+/g, (m) => { keys.push(m.slice(1)); return '([^/]+)'; })}$`);
  routes.push({ method, regex, keys, handler });
}

// Saúde e sessão ------------------------------------------------------------
route('GET', '/health', () => ({ ok: true, app: 'crm-ss-capital-prime-oficial' }));
route('GET', '/api/bootstrap', (req) => {
  const needsSetup = db.users.length === 0;
  return {
    needsSetup,
    /* Só diz QUE o token é exigido (quando CRM_SETUP_TOKEN está
       definido); o valor nunca sai pela API. Sem a variável: false. */
    setupTokenRequired: needsSetup && setupTokenRequired(),
    companyName: db.settings.companyName,
    user: publicUser(currentUser(req)),
  };
});
route('POST', '/api/setup', (req, res, body) => {
  if (db.users.length > 0) throw new HttpError(409, 'O CRM já foi configurado. Faça login.');
  /* Primeiro acesso SEM token por padrão (decisão do Flavio, dono/
   * gestor, em 2026-12-13). A trava só entra quando CRM_SETUP_TOKEN
   * está definido no ambiente; aí tentativa errada tem limite, para
   * não testar token à vontade. */
  const setupKey = rateLimitKey(req, 'setup-token');
  if (setupTokenRequired()) {
    if (recentLoginFailures(setupKey).length >= LOGIN_MAX_FAILURES) {
      audit('setup.failure', null, { reason: 'rate_limited' });
      throw new HttpError(429,
        'Muitas tentativas de primeiro acesso. Aguarde alguns minutos e tente novamente.');
    }
    if (!setupTokenOk(body.setupToken)) {
      const list = recentLoginFailures(setupKey);
      list.push(Date.now());
      loginFailures.set(setupKey, list);
      audit('setup.failure', null, {
        email: str(body.email).slice(0, 254).toLowerCase(), reason: 'invalid_token',
      });
      throw new HttpError(403,
        'Token de primeiro acesso inválido. Confira o token definido em '
        + 'CRM_SETUP_TOKEN no servidor e tente de novo.');
    }
  }
  const data = validateNewAccount(body);
  const user = {
    id: uid(), name: data.name, email: data.email, ...hashPassword(data.password),
    role: 'gestor', sellerId: null, photo: null, active: true, createdAt: nowIso(),
  };
  db.users.push(user);
  createSession(res, req, user.id); // já salva o banco
  loginFailures.delete(setupKey);
  audit('setup.success', user, { email: user.email });
  return { status: 201, body: { user: publicUser(user) } };
});
// Rate limit em memória (janela deslizante). Por padrão a chave usa o
// endereço real da conexão (socket), NUNCA o X-Forwarded-For: esse
// cabeçalho é forjável pelo cliente e trocá-lo a cada tentativa furava
// o limite. Atrás de proxy conhecido, CRM_TRUST_PROXY=1 faz valer o
// primeiro IP do X-Forwarded-For. O login limita por conta (e-mail)
// E por e-mail+IP: rodar IP não contorna, e o limite da conta vale
// mesmo com IP compartilhado atrás de proxy.
const loginFailures = new Map();
const dummyPassword = hashPassword(crypto.randomBytes(24).toString('hex'));
function clientIp(req) {
  if (TRUST_PROXY) {
    const forwarded = str(req.headers['x-forwarded-for']).split(',')[0].trim();
    if (forwarded) return forwarded.slice(0, 64);
  }
  return (req.socket && req.socket.remoteAddress) || 'sem-ip';
}
function rateLimitKey(req, identity) {
  return `${identity}|${clientIp(req)}`;
}
function loginKeys(req, email) {
  return [`login|conta|${email}`, rateLimitKey(req, `login|${email}`)];
}
function recentLoginFailures(key) {
  const cutoff = Date.now() - LOGIN_WINDOW_MS;
  if (loginFailures.size > 10000) { // poda ocasional p/ não crescer sem fim
    for (const [k, list] of loginFailures) {
      if (!list.some((t) => t > cutoff)) loginFailures.delete(k);
    }
  }
  const list = (loginFailures.get(key) || []).filter((t) => t > cutoff);
  if (list.length) loginFailures.set(key, list); else loginFailures.delete(key);
  return list;
}
route('POST', '/api/login', (req, res, body) => {
  const email = capStr(body.email, 254, 'E-mail').toLowerCase();
  const password = typeof body.password === 'string' ? body.password : '';
  const keys = loginKeys(req, email);
  if (keys.some((key) => recentLoginFailures(key).length >= LOGIN_MAX_FAILURES)) {
    audit('login.failure', null, { email, reason: 'rate_limited' });
    throw new HttpError(429,
      'Muitas tentativas de login. Aguarde alguns minutos e tente novamente.');
  }
  const user = db.users.find((u) => u.email === email);
  // Senha dummy quando o e-mail não existe: mesmo custo, sem revelar existência.
  // Senha antiga curta continua entrando: a regra dos 12 vale só p/ senha nova.
  const passwordOk = password.length <= 200
    && verifyPassword(password, user || dummyPassword);
  if (!user || !passwordOk) {
    for (const key of keys) {
      const list = recentLoginFailures(key);
      list.push(Date.now());
      loginFailures.set(key, list);
    }
    audit('login.failure', user || null, { email, reason: 'invalid_credentials' });
    throw new HttpError(401, 'E-mail ou senha incorretos.');
  }
  if (!user.active) {
    audit('login.failure', user, { email, reason: 'inactive' });
    throw forbidden('Este acesso está desativado. Fale com o gestor.');
  }
  for (const key of keys) loginFailures.delete(key);
  createSession(res, req, user.id);
  audit('login.success', user, { email: user.email });
  return { user: publicUser(user) };
});
route('POST', '/api/logout', (req, res) => {
  const token = sessionToken(req);
  if (token) {
    const hash = tokenHash(token);
    for (const client of [...liveClients]) {
      if (client.tokenHash === hash) { try { client.res.end(); } catch { /* já fechou */ } liveClients.delete(client); }
    }
  }
  if (token) {
    db.sessions = db.sessions.filter((s) => s.tokenHash !== tokenHash(token));
    saveDb();
  }
  res.setHeader('Set-Cookie', sessionCookie(req, '', 0));
  return { ok: true };
});
route('GET', '/api/me', (req) => ({ user: publicUser(requireUser(req)) }));
/* Keepalive do Modo TV: qualquer papel logado pode manter a própria
   sessão viva enquanto a TV da sala está ligada (teto absoluto no
   renewSession). Não devolve dado nenhum além do vencimento. */
route('POST', '/api/tv/keepalive', (req, res) => {
  requireUser(req);
  const session = renewSession(res, req);
  if (!session) throw new HttpError(401, 'Sessão expirada. Faça login novamente.');
  return { ok: true, expiresAt: session.expiresAt };
});
route('PUT', '/api/me/photo', (req, res, body) => {
  const user = requireUser(req);
  // Cada um troca só a própria foto; gestor troca a de vendedor pela Equipe.
  const targetId = str(body.userId || body.id);
  if (targetId && targetId !== user.id) {
    throw forbidden('Você só pode trocar a sua própria foto.');
  }
  if (!body || body.photo === undefined) throw bad('Escolha uma foto para enviar ou use a opção de remover a foto.');
  const photo = profilePhotoOrNull(body.photo);
  syncUserSellerPhoto(user, photo);
  saveDb();
  return { user: publicUser(user) };
});
route('POST', '/api/change-password', (req, res, body) => {
  const user = requireUser(req);
  /* Mesmo limite do login: senha atual errada repetida trava por um
     tempo (chave por usuário + endereço real da conexão). */
  const key = rateLimitKey(req, `change-password|${user.id}`);
  if (recentLoginFailures(key).length >= LOGIN_MAX_FAILURES) {
    throw new HttpError(429,
      'Muitas tentativas de trocar a senha. Aguarde alguns minutos e tente novamente.');
  }
  if (!verifyPassword(typeof body.current === 'string' ? body.current : '', user)) {
    const list = recentLoginFailures(key);
    list.push(Date.now());
    loginFailures.set(key, list);
    throw new HttpError(401, 'Senha atual incorreta.');
  }
  loginFailures.delete(key);
  validateNewPassword(body.next, 'A nova senha');
  Object.assign(user, hashPassword(body.next));
  const keep = tokenHash(sessionToken(req) || '');
  db.sessions = db.sessions.filter((s) => s.userId !== user.id || s.tokenHash === keep);
  saveDb();
  audit('access.password_changed', user, { targetUserId: user.id });
  return { ok: true };
});
route('GET', '/api/state', (req, res, body, params, query) => {
  const user = requireUser(req);
  const month = isMonthStr(query.get('month')) ? query.get('month') : todaySP().slice(0, 7);
  return buildState(user, month);
});

// Leads ---------------------------------------------------------------------
route('POST', '/api/leads', (req, res, body) => {
  const user = requireUser(req);
  requireNotAdministrativo(user);
  const lead = newLead(body, user);
  if (lead.stage === 'fechado_ganho') assertClosingComplete(lead, body);
  db.leads.push(lead);
  saveDb();
  return { status: 201, body: lead };
});
route('PUT', '/api/leads/:id', (req, res, body, params) => {
  const user = requireUser(req);
  requireNotAdministrativo(user);
  const lead = findOr404(db.leads, params.id, 'Lead');
  assertOwns(user, lead.sellerId);
  /* Trabalha em cópia: validação que falha não deixa nada pela metade,
     igual à ficha cadastral. */
  const beforeLead = structuredClone(lead);
  const nextLead = structuredClone(lead);
  applyLeadFields(nextLead, body, user, { allowSellerChange: true });
  if (!nextLead.name) throw bad('Informe o nome do cliente.');
  const leadSales = db.sales.filter((sale) => sale.leadId === lead.id && !sale.isTest);
  const activeSales = leadSales.filter((sale) =>
    sale.status === 'aguardando' || sale.status === 'aprovada');
  const approvedSales = activeSales.filter((sale) => sale.status === 'aprovada');
  /* Grupo/cota/administradora não são apagados do lead enquanto há
     venda ativa: vazio herda o valor da venda. */
  for (const sale of activeSales) {
    if (!str(nextLead.group) && str(sale.group)) nextLead.group = sale.group;
    if (!str(nextLead.quota) && str(sale.quota)) nextLead.quota = sale.quota;
    if (!nextLead.administradoraId && sale.administradoraId) {
      nextLead.administradoraId = sale.administradoraId;
    }
  }
  if (nextLead.stage === 'fechado_ganho' && beforeLead.stage !== 'fechado_ganho') {
    /* Só fecha como ganho com venda registrada não-devolvida e ficha
       completa: venda devolvida (ou campo solto no corpo) não valida. */
    const sale = activeSales.find((x) => closingMissing(nextLead, x).length === 0)
      || activeSales[0] || null;
    if (!sale) {
      throw new HttpError(422,
        'Ficha incompleta. Falta: venda registrada aguardando ou aprovada.',
        ['venda registrada aguardando ou aprovada']);
    }
    assertClosingComplete(nextLead, sale);
  }
  if (approvedSales.length) {
    /* Ficha de venda aprovada não perde dado obrigatório: apagar ou
       invalidar nome/telefone/e-mail/CPF/crédito/vendedor (ou cônjuge
       quando casado) é recusado, como na ficha cadastral. Documento
       fixado não muda por aqui, então sai da conta. */
    const docMissing = new Set(REQUIRED_DOC_KEYS
      .map((key) => `${docCategory(key).label.toLowerCase()} fixado`));
    if (!nextLead.sellerId) {
      throw new HttpError(422, 'Ficha incompleta. Falta: vendedor.', ['vendedor']);
    }
    /* Campo só da venda (lance, parcelas, data, carta) não se corrige
       pelo lead: não trava a edição do cadastro por ele. */
    const saleOnlyMissing = new Set(['lance (%)', 'valor de entrada',
      'parcela original', 'parcela reduzida', 'data da venda',
      'carta contratada (valor da venda)']);
    for (const sale of approvedSales) {
      const missing = closingMissing(nextLead, sale)
        .filter((m) => !docMissing.has(m) && !saleOnlyMissing.has(m));
      if (missing.length) {
        throw new HttpError(422, `Ficha incompleta. Falta: ${missing.join(', ')}.`, missing);
      }
    }
  }
  /* Mudança crítica com venda aprovada reabre a conferência e cancela
     a comissão, consistente com ficha/venda/documento: nome, CPF,
     contato, crédito, vendedor, etapa saindo de fechado_ganho e os
     demais campos críticos da ficha (estado civil/cônjuge, segmento,
     administradora, grupo, cota). Observação/retorno/captação e
     completar cadastro (RG, endereço...) não reabrem. */
  const criticalKeys = ['name', 'phone', 'email', 'cpf', 'maritalStatus',
    'segment', 'credit', 'sellerId', 'administradoraId', 'group', 'quota'];
  const spouseMatters = ['casado', 'uniao_estavel'].includes(beforeLead.maritalStatus)
    || ['casado', 'uniao_estavel'].includes(nextLead.maritalStatus);
  const spouseOf = (l) => (l.spouse ? {
    name: l.spouse.name || null, phone: l.spouse.phone || null,
    email: l.spouse.email || null, cpf: l.spouse.cpf || null,
  } : null);
  const criticalChange = criticalKeys.some((key) =>
    JSON.stringify(beforeLead[key] ?? null) !== JSON.stringify(nextLead[key] ?? null))
    || (spouseMatters
      && JSON.stringify(spouseOf(beforeLead)) !== JSON.stringify(spouseOf(nextLead)))
    || (beforeLead.stage === 'fechado_ganho' && nextLead.stage !== 'fechado_ganho');
  let reopenedReview = false;
  if (criticalChange && approvedSales.length) {
    for (const sale of approvedSales) {
      sale.status = 'aguardando';
      sale.review = null;
      resetAssemblyConfirmation(sale);
      sale.preCheckPending = !hasPreCheckAudio(lead.id);
      sale.updatedAt = nowIso();
      cancelCommissionForSale(sale,
        'Cadastro de cliente com venda aprovada foi alterado e ela voltou para conferência do administrativo.');
    }
    reopenedReview = true;
  }
  nextLead.updatedAt = nowIso();
  Object.assign(lead, nextLead);
  saveDb();
  return { ...lead, reopenedReview };
});
route('DELETE', '/api/leads/:id', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor pode excluir leads.');
  const lead = findOr404(db.leads, params.id, 'Lead');
  if (db.sales.some((s) => s.leadId === lead.id)) {
    throw new HttpError(409, 'Este lead possui venda registrada e não pode ser excluído.');
  }
  const docsToRemove = documentsOfLead(lead.id);
  db.leads = db.leads.filter((l) => l.id !== lead.id);
  db.documents = (db.documents || []).filter((d) => d.leadId !== lead.id);
  for (const s of db.surveys) if (s.leadId === lead.id) s.leadId = null;
  for (const a of db.activities) if (a.leadId === lead.id) a.leadId = null;
  /* Banco primeiro: se salvar falhar, nenhum arquivo foi apagado e o
     lead continua inteiro. Arquivo órfão é recuperável; documento
     apagado com o cadastro ainda vivo, não. */
  saveDb();
  audit('lead.deleted', user, { leadId: lead.id, documentsRemoved: docsToRemove.length });
  for (const doc of docsToRemove) removeStoredFile(doc);
  return { ok: true };
});
route('POST', '/api/leads/:id/followup', (req, res, body, params) => {
  const user = requireUser(req);
  requireNotAdministrativo(user);
  const lead = findOr404(db.leads, params.id, 'Lead');
  assertOwns(user, lead.sellerId);
  if (body.action === 'postpone') {
    const days = num(body.days);
    if (!Number.isInteger(days) || days < 1 || days > 365) throw bad('Informe em quantos dias adiar (1 a 365).');
    const base = lead.nextContact && lead.nextContact > todaySP() ? lead.nextContact : todaySP();
    lead.nextContact = addDays(base, days);
  } else if (body.action === 'done') {
    if (body.nextContact && !isDateStr(body.nextContact)) throw bad('Data de retorno inválida.');
    lead.nextContact = body.nextContact || null;
  } else {
    throw bad('Ação de retorno inválida.');
  }
  lead.updatedAt = nowIso();
  saveDb();
  return lead;
});

// Ficha cadastral -----------------------------------------------------------
/**
 * A ficha é da SS Capital Prime (não é dentro do sistema da administradora):
 * o administrativo abre a ficha no nosso CRM e usa os dados organizados
 * como guia/fonte enquanto preenche no sistema da administradora.
 * Gestor e administrativo preenchem; vendedor só vê a dos próprios clientes.
 * Preencher RG/nascimento/endereço não mexe na aprovação; mudar dado
 * crítico de venda já aprovada devolve a venda para nova conferência.
 */
const FICHA_LEAD_KEYS = [
  'name', 'phone', 'email', 'cpf', 'rg', 'rgIssuer', 'birthDate', 'profession',
  'monthlyIncome', 'address', 'addressNumber', 'addressComplement',
  'neighborhood', 'city', 'state', 'zipCode', 'maritalStatus', 'spouse',
  'segment', 'credit', 'administradoraId', 'group', 'quota', 'notes',
];
const FICHA_SALE_KEYS = [
  'value', 'netCredit', 'segment', 'date', 'group', 'quota', 'administradoraId',
  'code', 'bidPercent', 'entryValue', 'installmentOriginal', 'installmentReduced',
];
/* Completar cadastro (RG, nascimento, endereço...) não reabre a aprovação. */
const FICHA_NON_CRITICAL_LEAD_KEYS = new Set([
  'rg', 'rgIssuer', 'birthDate', 'profession', 'monthlyIncome', 'address',
  'addressNumber', 'addressComplement', 'neighborhood', 'city', 'state',
  'zipCode', 'notes',
]);
function pickKeys(raw, keys) {
  const out = {};
  if (!raw || typeof raw !== 'object') return out;
  for (const key of keys) if (raw[key] !== undefined) out[key] = raw[key];
  return out;
}
function fichaSaleFor(lead, saleId) {
  const sales = db.sales.filter((s) => s.leadId === lead.id && !s.isTest);
  if (saleId) {
    const sale = sales.find((s) => s.id === saleId);
    if (!sale) throw notFound('Venda não encontrada para este cliente.');
    return sale;
  }
  return sales.slice().sort((a, b) => String(b.updatedAt || b.createdAt || '')
    .localeCompare(String(a.updatedAt || a.createdAt || '')))[0] || null;
}
function fichaPayload(user, lead, sale, extra = {}) {
  const seller = db.sellers.find((s) => s.id === ((sale && sale.sellerId) || lead.sellerId));
  const administradora = db.administradoras.find((a) => a.id
    === ((sale && sale.administradoraId) || lead.administradoraId));
  return {
    lead, sale: sale || null,
    seller: seller ? { id: seller.id, name: seller.name } : null,
    administradora: administradora
      ? { id: administradora.id, name: administradora.name } : null,
    canEdit: isGestor(user) || isAdministrativo(user),
    /* Enviar/substituir documento: gestor ou vendedor dono do cliente.
     * Administrativo lê/abre na conferência; excluir é só do gestor. */
    canUploadDocuments: isGestor(user)
      || (isVendedor(user) && !!user.sellerId && lead.sellerId === user.sellerId),
    canDeleteDocuments: isGestor(user),
    missing: sale ? closingMissing(lead, sale) : [],
    documents: documentsPayload(lead),
    ...extra,
  };
}
route('GET', '/api/leads/:id/ficha', (req, res, body, params, query) => {
  const user = requireUser(req);
  const lead = findOr404(db.leads, params.id, 'Cliente');
  assertOwns(user, lead.sellerId); // vendedor: só a ficha dos próprios clientes
  const sale = fichaSaleFor(lead, str(query.get('saleId')));
  return fichaPayload(user, lead, sale);
});
route('PUT', '/api/leads/:id/ficha', (req, res, body, params, query) => {
  const user = requireUser(req);
  requireRole(user, ['gestor', 'administrativo'],
    'Só o gestor ou o administrativo pode preencher a ficha cadastral.');
  const lead = findOr404(db.leads, params.id, 'Cliente');
  const sale = fichaSaleFor(lead, str(body.saleId || query.get('saleId')));
  const leadPatch = pickKeys(body.lead, FICHA_LEAD_KEYS);
  const salePatch = pickKeys(body.sale, FICHA_SALE_KEYS);
  if (!sale && Object.keys(salePatch).length) {
    throw bad('Este cliente ainda não tem venda registrada para preencher os dados da venda.');
  }
  // Trabalha em cópias: erro de validação/trava não deixa nada pela metade.
  const nextLead = structuredClone(lead);
  const nextSale = sale ? structuredClone(sale) : null;
  const beforeLead = structuredClone(lead);
  const beforeSale = sale ? structuredClone(sale) : null;
  applyLeadFields(nextLead, leadPatch, user);
  if (!nextLead.name) throw bad('Informe o nome completo do cliente.');
  if (nextSale) applySaleFields(nextSale, salePatch, nextLead);
  if (nextSale) {
    /* Salvar a ficha sem finalizar é liberado (documento pode ser fixado
     * depois), mas dado de fechamento não pode ser apagado/incompleto. */
    const docMissing = new Set(REQUIRED_DOC_KEYS
      .map((key) => `${docCategory(key).label.toLowerCase()} fixado`));
    const missing = closingMissing(nextLead, nextSale)
      .filter((m) => !docMissing.has(m));
    if (missing.length) {
      throw new HttpError(422, `Ficha incompleta. Falta: ${missing.join(', ')}.`, missing);
    }
    assertNoDuplicateSale(nextSale);
  }
  const changed = (before, after, keys) => keys.some((key) => JSON.stringify(
    before ? before[key] ?? null : null) !== JSON.stringify(after ? after[key] ?? null : null));
  const spouseMatters = ['casado', 'uniao_estavel'].includes(beforeLead.maritalStatus)
    || ['casado', 'uniao_estavel'].includes(nextLead.maritalStatus);
  const criticalLeadChange = changed(beforeLead, nextLead,
    FICHA_LEAD_KEYS.filter((key) => !FICHA_NON_CRITICAL_LEAD_KEYS.has(key)
      && key !== 'spouse'))
    || (spouseMatters && JSON.stringify((beforeLead.spouse && {
      name: beforeLead.spouse.name || null, phone: beforeLead.spouse.phone || null,
      email: beforeLead.spouse.email || null, cpf: beforeLead.spouse.cpf || null,
    }) || null) !== JSON.stringify((nextLead.spouse && {
      name: nextLead.spouse.name || null, phone: nextLead.spouse.phone || null,
      email: nextLead.spouse.email || null, cpf: nextLead.spouse.cpf || null,
    }) || null));
  const saleChange = nextSale ? changed(beforeSale, nextSale, FICHA_SALE_KEYS) : false;
  let reopenedReview = false;
  if (nextSale && nextSale.status === 'aprovada' && (criticalLeadChange || saleChange)) {
    nextSale.status = 'aguardando';
    nextSale.review = null;
    resetAssemblyConfirmation(nextSale);
    nextSale.preCheckPending = !hasPreCheckAudio(nextLead.id);
    reopenedReview = true;
  }
  if (reopenedReview) {
    cancelCommissionForSale(nextSale,
      'Ficha de venda aprovada foi alterada e voltou para conferência do administrativo.');
  }
  if (nextSale && nextSale.status !== 'devolvida') {
    nextLead.group = nextSale.group;
    nextLead.quota = nextSale.quota;
    nextLead.administradoraId = nextSale.administradoraId;
  }
  nextLead.updatedAt = nowIso();
  Object.assign(lead, nextLead);
  if (sale) {
    nextSale.updatedAt = nowIso();
    Object.assign(sale, nextSale);
  }
  saveDb();
  return fichaPayload(user, lead, sale, { reopenedReview });
});

// Documentos do cliente + áudio da pré-checagem -----------------------------
/**
 * Arquivos ficam em DATA_DIR/uploads (fora da área pública, nome aleatório
 * em disco) e só são servidos por GET /api/documents/:id/file com login e
 * permissão conferidos. O tipo é validado pela assinatura do arquivo
 * (magic bytes), nunca só pela extensão ou pelo Content-Type declarado.
 */
function removeStoredFile(doc) {
  if (!doc || !doc.storedName) return;
  try { fs.unlinkSync(path.join(UPLOADS_DIR, path.basename(doc.storedName))); }
  catch { /* arquivo já ausente: metadado manda */ }
}
function sniffFile(bytes, category) {
  const head = bytes.subarray(0, 16);
  const ascii = (from, to) => head.subarray(from, to).toString('latin1');
  const brand = ascii(8, 12);
  if (category === 'pre_checagem') {
    if (ascii(0, 4) === 'OggS') return { mime: 'audio/ogg', ext: 'ogg' };
    if (ascii(0, 3) === 'ID3' || (head[0] === 0xff && [0xfb, 0xf3, 0xf2].includes(head[1]))) {
      return { mime: 'audio/mpeg', ext: 'mp3' };
    }
    if (ascii(0, 4) === 'RIFF' && ascii(8, 12) === 'WAVE') return { mime: 'audio/wav', ext: 'wav' };
    if (head[0] === 0x1a && head[1] === 0x45 && head[2] === 0xdf && head[3] === 0xa3) {
      return { mime: 'audio/webm', ext: 'webm' };
    }
    if (ascii(4, 8) === 'ftyp' && ['M4A ', 'M4B ', 'mp42', 'isom', 'iso2', 'mp41'].includes(brand)) {
      return { mime: 'audio/mp4', ext: 'm4a' };
    }
    if (ascii(0, 5) === '#!AMR') return { mime: 'audio/amr', ext: 'amr' };
    if (head[0] === 0xff && [0xf1, 0xf9].includes(head[1])) return { mime: 'audio/aac', ext: 'aac' };
    if (ascii(0, 4) === 'fLaC') return { mime: 'audio/flac', ext: 'flac' };
    return null;
  }
  if (ascii(0, 5) === '%PDF-') return { mime: 'application/pdf', ext: 'pdf' };
  if (head[0] === 0xff && head[1] === 0xd8 && head[2] === 0xff) {
    return { mime: 'image/jpeg', ext: 'jpg' };
  }
  if (head[0] === 0x89 && ascii(1, 4) === 'PNG') return { mime: 'image/png', ext: 'png' };
  if (ascii(0, 4) === 'RIFF' && ascii(8, 12) === 'WEBP') return { mime: 'image/webp', ext: 'webp' };
  if (ascii(4, 8) === 'ftyp' && ['heic', 'heix', 'hevc', 'mif1', 'msf1', 'heif'].includes(brand)) {
    return { mime: 'image/heic', ext: 'heic' };
  }
  return null;
}
function sanitizeFileName(raw, fallback) {
  let name = str(raw);
  try { name = decodeURIComponent(name); } catch { /* mantém como veio */ }
  name = name.replace(/[\\/]/g, ' ').replace(/[\u0000-\u001f\u007f"]/g, '').trim();
  return (name || fallback).slice(0, 160);
}
function assertCanUploadDocument(user, lead) {
  if (isAdministrativo(user)) {
    throw forbidden('O administrativo só lê e confere os documentos; quem envia é o vendedor ou o gestor.');
  }
  requireSellerLink(user);
  assertOwns(user, lead.sellerId); // vendedor: só nos próprios clientes
}
route('GET', '/api/leads/:id/documents', (req, res, body, params) => {
  const user = requireUser(req);
  const lead = findOr404(db.leads, params.id, 'Cliente');
  assertOwns(user, lead.sellerId);
  return {
    leadId: lead.id,
    canUpload: isGestor(user)
      || (isVendedor(user) && !!user.sellerId && lead.sellerId === user.sellerId),
    canDelete: isGestor(user),
    documents: documentsPayload(lead),
  };
});
route('DELETE', '/api/documents/:id', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor pode excluir documento fixado.');
  const doc = findOr404(db.documents || [], params.id, 'Documento');
  const cat = docCategory(doc.category);
  if (cat && cat.required && activeSaleOfLead(doc.leadId)) {
    throw new HttpError(409,
      `${cat.label} é obrigatório e a venda está ativa: não pode ser excluído. `
      + 'Se precisar trocar, use Substituir.');
  }
  if (doc.category === 'comprovante_pagamento'
    && db.sales.some((s) => s.leadId === doc.leadId && !s.isTest && s.status === 'aprovada')) {
    throw new HttpError(409,
      'O comprovante de pagamento de venda aprovada não pode ser excluído. '
      + 'Se precisar trocar, use Substituir.');
  }
  db.documents = db.documents.filter((d) => d.id !== doc.id);
  if (doc.category === 'pre_checagem') {
    // Sem o áudio, o alerta âmbar volta (nunca trava a venda).
    for (const sale of db.sales) {
      if (sale.leadId === doc.leadId && !sale.isTest) sale.preCheckPending = true;
    }
  }
  saveDb();
  audit('document.deleted', user, {
    documentId: doc.id, leadId: doc.leadId, category: doc.category,
  });
  removeStoredFile(doc);
  const lead = db.leads.find((l) => l.id === doc.leadId);
  return { ok: true, documents: lead ? documentsPayload(lead) : [] };
});
/** Envio binário (POST /api/leads/:id/documents, cabeçalhos x-doc-category
 *  e x-file-name). Uma vaga por categoria: enviar de novo substitui. */
async function handleDocumentUpload(req, res, leadId) {
  let user = requireUser(req);
  let lead = findOr404(db.leads, leadId, 'Cliente');
  assertCanUploadDocument(user, lead);
  const category = str(req.headers['x-doc-category']);
  const cat = docCategory(category);
  if (!cat) throw bad('Categoria de documento inválida.');
  const limit = cat.audio ? MAX_AUDIO_BYTES : MAX_DOC_BYTES;
  const bytes = await readRawBody(req, Math.max(limit, MAX_AUDIO_BYTES));
  /* O corpo pode demorar (áudio grande, rede lenta): reconfere sessão
     e permissão com o estado atual antes de gravar qualquer coisa —
     lead transferido/excluído ou acesso desativado no meio do envio
     não fixa documento. */
  user = requireUser(req);
  lead = findOr404(db.leads, leadId, 'Cliente');
  assertCanUploadDocument(user, lead);
  if (!bytes.length) throw bad('Arquivo vazio. Escolha o arquivo novamente.');
  if (bytes.length > limit) {
    throw new HttpError(413, cat.audio
      ? 'Áudio muito grande. O limite é 16 MB por áudio de pré-checagem.'
      : 'Arquivo muito grande. O limite é 8 MB por documento (PDF ou foto).');
  }
  const sniffed = sniffFile(bytes, category);
  if (!sniffed) {
    throw bad(cat.audio
      ? 'Formato de áudio não aceito. Envie o áudio do WhatsApp (.opus/.ogg) ou grave no CRM '
        + '(também aceita MP3, M4A, WAV, WebM e AMR).'
      : 'Formato não aceito. Envie PDF ou foto (JPG, PNG, WebP ou HEIC do iPhone).');
  }
  const snapshot = structuredClone(db);
  const previous = documentOf(lead.id, category);
  const storedName = `${uid()}.${sniffed.ext}`;
  const doc = {
    id: uid(), leadId: lead.id, category,
    fileName: sanitizeFileName(req.headers['x-file-name'],
      cat.audio ? `pre-checagem.${sniffed.ext}` : `${category}.${sniffed.ext}`),
    mime: sniffed.mime, size: bytes.length, storedName,
    uploadedBy: user.id, uploadedAt: nowIso(),
  };
  let reopenedReview = false;
  try {
    fs.mkdirSync(UPLOADS_DIR, { recursive: true });
    fs.writeFileSync(path.join(UPLOADS_DIR, storedName), bytes);
    if (previous) db.documents = db.documents.filter((d) => d.id !== previous.id);
    db.documents.push(doc);
    if (cat.audio) {
      for (const sale of db.sales) {
        if (sale.leadId === lead.id && !sale.isTest) sale.preCheckPending = false;
      }
    } else if (previous) {
      /* Trocar documento/comprovante de venda já aprovada devolve a venda
       * para nova conferência do administrativo. */
      for (const sale of db.sales) {
        if (sale.leadId === lead.id && !sale.isTest && sale.status === 'aprovada') {
          sale.status = 'aguardando';
          sale.review = null;
          resetAssemblyConfirmation(sale);
          sale.preCheckPending = !hasPreCheckAudio(lead.id);
          sale.updatedAt = nowIso();
          reopenedReview = true;
          cancelCommissionForSale(sale,
            'Documento de venda aprovada foi substituído e ela voltou para conferência do administrativo.');
        }
      }
    }
    saveDb();
  } catch (err) {
    db = snapshot;
    try { fs.unlinkSync(path.join(UPLOADS_DIR, storedName)); } catch { /* ok */ }
    throw err;
  }
  if (previous) removeStoredFile(previous);
  return sendJson(req, res, 201, {
    document: publicDocument(doc), documents: documentsPayload(lead), reopenedReview,
  });
}
/** Abertura do arquivo: só com login e permissão; nunca por URL pública. */
function serveDocumentFile(req, res, documentId) {
  const user = requireUser(req);
  const doc = findOr404(db.documents || [], documentId, 'Documento');
  const lead = findOr404(db.leads, doc.leadId, 'Cliente');
  assertOwns(user, lead.sellerId); // vendedor: só documentos dos próprios
  const filePath = path.join(UPLOADS_DIR, path.basename(doc.storedName || ''));
  let stat;
  try { stat = fs.statSync(filePath); } catch { stat = null; }
  if (!stat || !stat.isFile()) {
    throw notFound('O arquivo deste documento não foi encontrado. Envie novamente.');
  }
  /* Auditoria de abertura/download (documento ou áudio), sem conteúdo. */
  if (req.method === 'GET') {
    audit('document.download', user, {
      documentId: doc.id, leadId: doc.leadId, category: doc.category,
      audio: doc.category === 'pre_checagem',
    });
  }
  const headers = {
    ...securityHeaders(req),
    'Content-Type': doc.mime,
    'Cache-Control': 'private, no-store',
    'Content-Disposition': `inline; filename*=UTF-8''${encodeURIComponent(doc.fileName)}`,
    'Accept-Ranges': 'bytes',
  };
  const range = str(req.headers.range).match(/^bytes=(\d*)-(\d*)$/);
  let start = 0;
  let end = stat.size - 1;
  let status = 200;
  if (range && (range[1] || range[2])) {
    if (range[1]) start = Number(range[1]);
    if (range[2]) end = Math.min(Number(range[2]), end);
    if (!range[1] && range[2]) { // sufixo: últimos N bytes
      start = Math.max(0, stat.size - Number(range[2]));
      end = stat.size - 1;
    }
    if (start > end || start >= stat.size) {
      res.writeHead(416, { ...headers, 'Content-Range': `bytes */${stat.size}` });
      return res.end();
    }
    status = 206;
    headers['Content-Range'] = `bytes ${start}-${end}/${stat.size}`;
  }
  headers['Content-Length'] = end - start + 1;
  res.writeHead(status, headers);
  if (req.method === 'HEAD') return res.end();
  return fs.createReadStream(filePath, { start, end }).pipe(res);
}

// Vendas --------------------------------------------------------------------
/**
 * EXCEÇÃO DE TESTE (pedido do Flavio): só o gestor registra venda de teste
 * para ver a Gamificação funcionando, sem documentos/CPF/grupo/cota e sem
 * conferência do administrativo — nasce aprovada e conta no ranking.
 * Fica marcada isTest em todo lugar e só pode ser excluída (não editada,
 * não revisada, não vira venda real). A trava das vendas reais não muda.
 */
route('POST', '/api/sales/test', (req, res, body) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor pode registrar venda de teste.');
  const sellerId = str(body.sellerId);
  if (!sellerId || !db.sellers.some((s) => s.id === sellerId)) {
    throw bad('Selecione o vendedor da venda de teste.');
  }
  assertSellerCanReceive(sellerId, null);
  const before = celebrationSnapshot(todaySP().slice(0, 7));
  const value = numField(body.value, 'Valor da venda de teste');
  if (!value || value <= 0) throw bad('Informe o valor da venda de teste (maior que zero).');
  const sale = {
    id: uid(), leadId: null, sellerId, value,
    clientName: capStr(body.clientName, 160, 'Cliente de teste') || 'Cliente de teste',
    segment: enumOr(body.segment, SEGMENTS, 'veiculos', 'Segmento'),
    date: todaySP(), group: '', quota: '', administradoraId: null,
    code: null, bidPercent: null, bidValue: null, netCredit: null, dm: null, entryValue: null,
    installmentOriginal: null, installmentReduced: null,
    status: 'aprovada', isTest: true, preCheckPending: false, assembly: emptyAssembly(),
    review: {
      by: user.id, at: nowIso(),
      reason: 'Venda de teste registrada pelo gestor para testar a Gamificação. Excluir depois do teste.',
      checklist: { docs: false, preCheck: false, payment: false, receipt: false },
    },
    createdAt: nowIso(), updatedAt: nowIso(),
  };
  db.sales.push(sale);
  const celebration = recordCelebration(sale, before, originTabOf(req));
  saveDb();
  broadcastCelebration(celebration);
  return { status: 201, body: { ...sale, celebration: publicCelebration(celebration) } };
});
route('DELETE', '/api/sales/:id', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor pode excluir venda de teste.');
  const sale = findOr404(db.sales, params.id, 'Venda');
  if (!sale.isTest) {
    throw forbidden('Só venda de teste pode ser excluída por aqui. Venda real não se apaga assim.');
  }
  db.sales = db.sales.filter((s) => s.id !== params.id);
  saveDb();
  audit('sale.deleted', user, { saleId: sale.id, isTest: true });
  return { ok: true, deletedTestSale: params.id };
});
route('POST', '/api/sales', (req, res, body) => {
  const user = requireUser(req);
  requireNotAdministrativo(user);
  requireSellerLink(user);
  if (!str(body.leadId)) {
    throw new HttpError(422, 'Ficha incompleta. Falta: lead vinculado.', ['lead vinculado']);
  }
  const lead = findOr404(db.leads, str(body.leadId), 'Lead');
  assertOwns(user, lead.sellerId);
  const sale = {
    id: uid(), leadId: lead.id,
    sellerId: isVendedor(user) ? user.sellerId : (str(body.sellerId) || lead.sellerId),
    value: null, segment: lead.segment, date: '', group: lead.group, quota: lead.quota,
    administradoraId: lead.administradoraId, code: null, bidPercent: null, bidValue: null, netCredit: null,
    dm: null, entryValue: null, installmentOriginal: null, installmentReduced: null,
    status: 'aguardando', review: null, preCheckPending: !hasPreCheckAudio(lead.id),
    assembly: emptyAssembly(),
    createdAt: nowIso(), updatedAt: nowIso(),
  };
  if (sale.sellerId && !db.sellers.some((s) => s.id === sale.sellerId)) throw bad('Vendedor não encontrado.');
  assertSellerCanReceive(sale.sellerId, null);
  applySaleFields(sale, body, lead);
  assertClosingComplete(lead, sale); // TRAVA: 422 + missing[]
  if (!sale.sellerId) sale.sellerId = lead.sellerId;
  if (lead.sellerId && sale.sellerId !== lead.sellerId) {
    throw bad('O vendedor da venda precisa ser o dono do lead. Redistribua o lead antes, se for trocar o vendedor.');
  }
  assertNoDuplicateSale(sale);
  db.sales.push(sale);
  lead.stage = 'fechado_ganho';
  lead.group = sale.group; lead.quota = sale.quota;
  lead.administradoraId = sale.administradoraId;
  lead.updatedAt = nowIso();
  saveDb();
  return { status: 201, body: sale };
});
route('PUT', '/api/sales/:id', (req, res, body, params) => {
  const user = requireUser(req);
  requireNotAdministrativo(user);
  const sale = findOr404(db.sales, params.id, 'Venda');
  if (sale.isTest) throw new HttpError(409, 'Venda de teste não pode ser editada. Exclua a venda de teste e registre outra, se precisar.');
  assertOwns(user, sale.sellerId);
  const saleBefore = JSON.stringify([sale.leadId, sale.sellerId, sale.value,
    sale.segment, sale.date, sale.group, sale.quota, sale.administradoraId,
    sale.code, sale.bidPercent, sale.bidValue, sale.netCredit, sale.entryValue,
    sale.installmentOriginal, sale.installmentReduced]);
  let lead = findOr404(db.leads, sale.leadId, 'Lead');
  // Troca de lead: precisa existir; vendedor só para lead próprio.
  if (body.leadId !== undefined && str(body.leadId) !== sale.leadId) {
    if (!str(body.leadId)) {
      throw new HttpError(422, 'Ficha incompleta. Falta: lead vinculado.', ['lead vinculado']);
    }
    lead = findOr404(db.leads, str(body.leadId), 'Lead');
    assertOwns(user, lead.sellerId);
    sale.leadId = lead.id;
  }
  // Troca de vendedor: vendedor só para si mesmo; gestor transfere.
  if (body.sellerId !== undefined) {
    const wanted = str(body.sellerId) || null;
    if (isVendedor(user)) {
      if (wanted && wanted !== user.sellerId) {
        throw forbidden('Você só pode atribuir a venda a você mesmo.');
      }
      sale.sellerId = user.sellerId;
    } else {
      if (wanted && !db.sellers.some((x) => x.id === wanted)) throw bad('Vendedor não encontrado.');
      assertSellerCanReceive(wanted, sale.sellerId);
      sale.sellerId = wanted;
    }
  }
  applySaleFields(sale, body, lead);
  assertClosingComplete(lead, sale);
  if (!sale.sellerId) sale.sellerId = lead.sellerId;
  if (lead.sellerId && sale.sellerId !== lead.sellerId) {
    throw bad('O vendedor da venda precisa ser o dono do lead. Redistribua o lead antes, se for trocar o vendedor.');
  }
  assertNoDuplicateSale(sale);
  const saleChanged = saleBefore !== JSON.stringify([sale.leadId, sale.sellerId,
    sale.value, sale.segment, sale.date, sale.group, sale.quota,
    sale.administradoraId, sale.code, sale.bidPercent, sale.bidValue,
    sale.netCredit, sale.entryValue, sale.installmentOriginal,
    sale.installmentReduced]);
  if (sale.status === 'aprovada' && saleChanged) {
    // Editou venda aprovada: volta para nova conferência do administrativo,
    // decisão e checklist zerados, pré-checagem pendente de novo.
    // A comissão dela é cancelada com motivo; nasce outra na reaprovação.
    sale.status = 'aguardando';
    sale.review = null;
    resetAssemblyConfirmation(sale);
    sale.preCheckPending = !hasPreCheckAudio(sale.leadId);
    cancelCommissionForSale(sale,
      'Venda aprovada foi editada e voltou para conferência do administrativo.');
  }
  if (sale.status !== 'devolvida') {
    lead.stage = 'fechado_ganho';
    lead.group = sale.group; lead.quota = sale.quota;
    lead.administradoraId = sale.administradoraId;
    lead.updatedAt = nowIso();
  }
  sale.updatedAt = nowIso();
  saveDb();
  return sale;
});
route('POST', '/api/sales/:id/resubmit', (req, res, body, params) => {
  const user = requireUser(req);
  requireNotAdministrativo(user);
  const sale = findOr404(db.sales, params.id, 'Venda');
  if (sale.isTest) throw new HttpError(409, 'Venda de teste não passa por conferência. Ela já nasce aprovada só para o teste.');
  assertOwns(user, sale.sellerId);
  if (sale.status !== 'devolvida') throw new HttpError(409, 'Só venda devolvida pode ser reenviada.');
  const lead = findOr404(db.leads, sale.leadId, 'Lead');
  assertOwns(user, lead.sellerId); // venda própria com lead alheio não reenvia
  // Correções podem vir no corpo do reenvio ou já ter sido feitas via PUT.
  if (body && Object.keys(body).length) {
    if (body.lead && typeof body.lead === 'object') applyLeadFields(lead, body.lead, user);
    applySaleFields(sale, body, lead);
  }
  backfillSaleFromLead(sale, lead); // mesmo sem corpo: vazio herda do lead
  assertClosingComplete(lead, sale);
  if (!sale.sellerId) sale.sellerId = lead.sellerId;
  assertNoDuplicateSale(sale); // duplicidade confere depois do backfill
  sale.status = 'aguardando';
  sale.updatedAt = nowIso();
  lead.stage = 'fechado_ganho';
  lead.group = sale.group; lead.quota = sale.quota;
  lead.administradoraId = sale.administradoraId;
  lead.updatedAt = nowIso();
  saveDb();
  return sale;
});
route('POST', '/api/sales/:id/review', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor', 'administrativo'], 'Só gestor ou administrativo pode revisar vendas.');
  const sale = findOr404(db.sales, params.id, 'Venda');
  if (sale.isTest) throw new HttpError(409, 'Venda de teste não passa por conferência do administrativo.');
  if (sale.status !== 'aguardando') throw new HttpError(409, 'Esta venda não está aguardando revisão.');
  const decision = enumOr(body.decision, ['aprovada', 'devolvida'], null, 'Decisão');
  if (!decision) throw bad('Informe a decisão: aprovada ou devolvida.');
  /* O administrativo seleciona o código na conferência: é ele que
   * define a grade e lança a comissão automática no borderô. */
  if (body.code !== undefined) sale.code = codeOrNull(body.code);
  const reason = capStr(body.reason, 2000, 'Motivo');
  if (decision === 'devolvida' && !reason) throw bad('Informe o motivo da devolução.');
  const raw = body.checklist && typeof body.checklist === 'object' ? body.checklist : {};
  const checklist = {
    docs: bool(raw.docs), preCheck: bool(raw.preCheck),
    payment: bool(raw.payment), receipt: bool(raw.receipt),
  };
  if (decision === 'aprovada') {
    // Aprovar exige documentação + pagamento + comprovante conferidos
    // (pré-checagem continua só alerta) e a ficha completa na trava.
    const leadForCheck = db.leads.find((l) => l.id === sale.leadId);
    const missing = closingMissing(leadForCheck, sale);
    if (!checklist.docs) missing.push('documentação conferida');
    if (!checklist.payment) missing.push('pagamento conferido');
    if (!documentFileExists(documentOf(sale.leadId, 'comprovante_pagamento'))) {
      missing.push('comprovante de pagamento fixado');
    }
    if (!checklist.receipt) missing.push('comprovante de pagamento conferido');
    if (!(sale.code >= 1 && sale.code <= 7)) {
      missing.push('código da venda (Código 1 a 7) selecionado pelo administrativo');
    }
    if (missing.length) {
      throw new HttpError(422, `Não dá para aprovar. Falta: ${missing.join(', ')}.`, missing);
    }
  }
  /* Assembleia pode já ser informada/confirmada na aprovação;
   * sem confirmação, o borderô nasce aguardando assembleia. */
  if (decision === 'aprovada'
    && (body.assemblyDate !== undefined || body.assemblyConfirmed !== undefined)) {
    applyAssembly(sale, body, user);
  }
  const before = decision === 'aprovada'
    ? celebrationSnapshot(str(sale.date).slice(0, 7) || todaySP().slice(0, 7)) : null;
  sale.status = decision;
  sale.review = { by: user.id, at: nowIso(), reason, checklist };
  /* A fonte da verdade é o áudio fixado: sem áudio, o alerta âmbar
   * continua mesmo se o checklist for marcado; com áudio, some. */
  checklist.preCheck = hasPreCheckAudio(sale.leadId);
  sale.preCheckPending = !checklist.preCheck; // alerta, não trava
  sale.updatedAt = nowIso();
  const lead = db.leads.find((l) => l.id === sale.leadId);
  if (lead) {
    backfillSaleFromLead(sale, lead);
    lead.stage = decision === 'aprovada' ? 'fechado_ganho' : 'negociacao';
    if (decision === 'aprovada') {
      lead.group = sale.group; lead.quota = sale.quota;
      lead.administradoraId = sale.administradoraId;
    }
    lead.updatedAt = nowIso();
  }
  /* Comissão: nasce na aprovação; na devolução, cancela com o motivo
   * da devolução (histórico preservado, nada é apagado). */
  if (decision === 'aprovada') createCommissionForSale(sale, sale.review.at);
  else {
    resetAssemblyConfirmation(sale);
    cancelCommissionForSale(sale, `Venda devolvida pelo administrativo: ${reason}`);
  }
  const celebration = decision === 'aprovada'
    ? recordCelebration(sale, before, originTabOf(req)) : null;
  saveDb();
  audit(decision === 'aprovada' ? 'sale.approved' : 'sale.returned', user, {
    saleId: sale.id, leadId: sale.leadId, code: sale.code || null,
  });
  if (celebration) broadcastCelebration(celebration);
  return celebration ? { ...sale, celebration: publicCelebration(celebration) } : sale;
});

/** Etapa da assembleia: administrativo ou gestor confirma, com a
 *  data, que a assembleia do grupo já passou e o cliente foi
 *  checado. É isso que libera o borderô pronto para enviar; antes,
 *  a parcela fica prevista/aguardando assembleia no borderô da
 *  semana. Vendedor não confirma (403) e não vê valores. */
route('POST', '/api/sales/:id/assembly', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor', 'administrativo'],
    'Só gestor ou administrativo pode confirmar a assembleia.');
  const sale = findOr404(db.sales, params.id, 'Venda');
  if (sale.isTest) throw new HttpError(409, 'Venda de teste não tem assembleia nem borderô.');
  if (sale.status !== 'aprovada') {
    throw new HttpError(409,
      'A assembleia só é confirmada depois que o administrativo aprova a venda com o código.');
  }
  applyAssembly(sale, {
    assemblyDate: body.assemblyDate !== undefined ? body.assemblyDate : body.date,
    assemblyConfirmed: body.assemblyConfirmed !== undefined
      ? body.assemblyConfirmed : body.confirmed,
  }, user);
  sale.updatedAt = nowIso();
  saveDb();
  const assembly = assemblyOf(sale);
  return {
    ...sale, assembly,
    assemblyConfirmed: assemblyConfirmed(sale),
    borderoStatus: assemblyConfirmed(sale) ? 'pronto_para_enviar' : 'aguardando_assembleia',
  };
});

// Levantamentos e atividades -------------------------------------------------
function applySurveyFields(survey, body, user) {
  requireSellerLink(user);
  const caps = {
    want: 160, wantDetails: 2000, urgency: 160, deadline: 160, decisor: 160,
    restrictionWhat: 2000, bank: 160, guarantorWho: 160,
  };
  for (const [key, max] of Object.entries(caps)) {
    if (body[key] !== undefined) survey[key] = capStr(body[key], max, 'Campo do levantamento');
  }
  if (body.value !== undefined) survey.value = numField(body.value, 'Valor do levantamento') ?? 0;
  if (body.installment !== undefined) survey.installment = numField(body.installment, 'Parcela') ?? 0;
  if (body.maritalStatus !== undefined) {
    survey.maritalStatus = enumOr(body.maritalStatus, MARITAL, 'solteiro', 'Estado civil');
  }
  for (const key of ['knowsConsorcio', 'knowsFinanciamento', 'knowsEmprestimo', 'restriction', 'knowsGuarantor']) {
    if (body[key] !== undefined) survey[key] = bool(body[key]);
  }
  if (body.hasGuarantor !== undefined) {
    survey.hasGuarantor = enumOr(body.hasGuarantor, GUARANTOR, 'nao_sabe', 'Fiador');
  }
  if (body.leadId !== undefined) {
    survey.leadId = str(body.leadId) || null;
    if (survey.leadId) {
      const lead = findOr404(db.leads, survey.leadId, 'Lead');
      assertOwns(user, lead.sellerId);
    }
  }
  if (isVendedor(user)) survey.sellerId = user.sellerId;
  else if (body.sellerId !== undefined) survey.sellerId = str(body.sellerId) || null;
  if (survey.sellerId && !db.sellers.some((s) => s.id === survey.sellerId)) throw bad('Vendedor não encontrado.');
  return survey;
}
route('POST', '/api/surveys', (req, res, body) => {
  const user = requireUser(req);
  requireNotAdministrativo(user);
  const survey = applySurveyFields({
    id: uid(), leadId: null, sellerId: null, want: '', wantDetails: '', value: 0,
    installment: 0, urgency: '', deadline: '', decisor: '', maritalStatus: 'solteiro',
    knowsConsorcio: false, knowsFinanciamento: false, knowsEmprestimo: false,
    restriction: false, restrictionWhat: '', bank: '', hasGuarantor: 'nao_sabe',
    knowsGuarantor: false, guarantorWho: '', createdAt: nowIso(),
  }, body, user);
  db.surveys.push(survey);
  saveDb();
  return { status: 201, body: survey };
});
route('PUT', '/api/surveys/:id', (req, res, body, params) => {
  const user = requireUser(req);
  requireNotAdministrativo(user);
  const survey = findOr404(db.surveys, params.id, 'Levantamento');
  assertOwns(user, survey.sellerId);
  applySurveyFields(survey, body, user);
  saveDb();
  return survey;
});
route('DELETE', '/api/surveys/:id', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor pode excluir levantamentos.');
  const survey = findOr404(db.surveys, params.id, 'Levantamento');
  db.surveys = db.surveys.filter((s) => s.id !== params.id);
  saveDb();
  audit('survey.deleted', user, { surveyId: survey.id, leadId: survey.leadId || null });
  return { ok: true };
});

function applyActivityFields(activity, body, user) {
  requireSellerLink(user);
  if (body.type !== undefined) activity.type = enumOr(body.type, ACTIVITY_TYPES, 'ligacao', 'Tipo de atividade');
  if (body.description !== undefined) activity.description = capStr(body.description, 2000, 'Descrição');
  if (body.date !== undefined) {
    if (body.date && !isDateStr(body.date)) throw bad('Data da atividade inválida.');
    if (body.date && body.date > todaySP()) throw bad('A data da atividade não pode ser futura.');
    activity.date = body.date || todaySP();
  }
  if (body.leadId !== undefined) {
    activity.leadId = str(body.leadId) || null;
    if (activity.leadId) assertOwns(user, findOr404(db.leads, activity.leadId, 'Lead').sellerId);
  }
  if (isVendedor(user)) activity.sellerId = user.sellerId;
  else if (body.sellerId !== undefined) activity.sellerId = str(body.sellerId) || null;
  if (activity.sellerId && !db.sellers.some((s) => s.id === activity.sellerId)) throw bad('Vendedor não encontrado.');
  return activity;
}
route('POST', '/api/activities', (req, res, body) => {
  const user = requireUser(req);
  requireNotAdministrativo(user);
  const activity = applyActivityFields({
    id: uid(), sellerId: null, type: 'ligacao', description: '',
    date: todaySP(), leadId: null, createdAt: nowIso(),
  }, body, user);
  if (!activity.description) throw bad('Descreva a atividade.');
  db.activities.push(activity);
  saveDb();
  return { status: 201, body: activity };
});
route('PUT', '/api/activities/:id', (req, res, body, params) => {
  const user = requireUser(req);
  requireNotAdministrativo(user);
  const activity = findOr404(db.activities, params.id, 'Atividade');
  assertOwns(user, activity.sellerId);
  applyActivityFields(activity, body, user);
  if (!activity.description) throw bad('Descreva a atividade.');
  saveDb();
  return activity;
});
route('DELETE', '/api/activities/:id', (req, res, body, params) => {
  const user = requireUser(req);
  requireNotAdministrativo(user);
  const activity = findOr404(db.activities, params.id, 'Atividade');
  if (!isGestor(user)) assertOwns(user, activity.sellerId); // gestor ou dono
  if (user.role === 'administrativo') throw forbidden('Administrativo não exclui atividades.');
  db.activities = db.activities.filter((a) => a.id !== activity.id);
  saveDb();
  audit('activity.deleted', user, { activityId: activity.id, leadId: activity.leadId || null });
  return { ok: true };
});

// Equipe: vendedores, equipes, administradoras, acessos, configurações ------
/** Excluir/desativar vendedor desativa o login vinculado e derruba as sessões. */
function deactivateSellerLogin(sellerId) {
  const linked = db.users.filter((u) => u.sellerId === sellerId);
  for (const u of linked) u.active = false;
  if (linked.length) {
    const ids = new Set(linked.map((u) => u.id));
    db.sessions = db.sessions.filter((sess) => !ids.has(sess.userId));
  }
}
route('POST', '/api/sellers', (req, res, body) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor cadastra vendedores.');
  const seller = {
    id: uid(), name: capStr(body.name, 160, 'Nome'),
    email: capStr(body.email, 254, 'E-mail').toLowerCase(),
    phone: capStr(body.phone, 32, 'Telefone'), teamId: str(body.teamId) || null,
    goal: numField(body.goal, 'Meta') ?? 0, photo: imageOrNull(body.photo, 'Foto') ?? null,
    active: true, deactivatedAt: null, createdAt: nowIso(),
  };
  if (!seller.name) throw bad('Informe o nome do vendedor.');
  if (seller.email && !validEmail(seller.email)) throw bad('E-mail do vendedor inválido.');
  if (seller.teamId && !db.teams.some((t) => t.id === seller.teamId)) throw bad('Equipe não encontrada.');
  db.sellers.push(seller);
  saveDb();
  return { status: 201, body: seller };
});
function publicSeller(seller, user) {
  if (!seller || isGestor(user)) return seller;
  const { email, phone, commissionSharePercent, ...rest } = seller;
  return rest;
}
route('PUT', '/api/sellers/:id', (req, res, body, params) => {
  const user = requireUser(req);
  const seller = findOr404(db.sellers, params.id, 'Vendedor');
  if (isVendedor(user)) {
    // Vendedor edita só a própria foto.
    if (seller.id !== user.sellerId) throw forbidden('Você só pode editar a sua própria foto.');
    const photo = imageOrNull(body.photo, 'Foto');
    if (photo !== undefined) syncSellerUserPhoto(seller, photo);
    saveDb();
    return publicSeller(seller, user);
  }
  requireRole(user, ['gestor'], 'Só o gestor edita vendedores.');
  const sellerWasActive = seller.active !== false;
  if (body.name !== undefined) seller.name = capStr(body.name, 160, 'Nome');
  if (body.email !== undefined) seller.email = capStr(body.email, 254, 'E-mail').toLowerCase();
  if (body.phone !== undefined) seller.phone = capStr(body.phone, 32, 'Telefone');
  if (body.teamId !== undefined) seller.teamId = str(body.teamId) || null;
  if (body.goal !== undefined) seller.goal = numField(body.goal, 'Meta') ?? 0;
  if (body.active !== undefined) {
    const wasActive = seller.active !== false;
    seller.active = bool(body.active, seller.active);
    /* Desligar NÃO apaga nada: perfil, leads, vendas e histórico ficam
       salvos p/ o gestor recapitular/redistribuir; só o login cai.
       Reativar o cadastro não reativa o login sozinho (segurança). */
    if (!seller.active && wasActive) seller.deactivatedAt = nowIso();
    if (seller.active) seller.deactivatedAt = null;
  }
  if (!seller.active) deactivateSellerLogin(seller.id);
  const photo = imageOrNull(body.photo, 'Foto');
  if (photo !== undefined) syncSellerUserPhoto(seller, photo);
  if (!seller.name) throw bad('Informe o nome do vendedor.');
  if (seller.email && !validEmail(seller.email)) throw bad('E-mail do vendedor inválido.');
  if (seller.teamId && !db.teams.some((t) => t.id === seller.teamId)) throw bad('Equipe não encontrada.');
  saveDb();
  if (sellerWasActive && !seller.active) {
    audit('seller.deactivated', user, { sellerId: seller.id });
    audit('access.deactivated', user, { sellerId: seller.id, via: 'seller' });
  }
  return seller;
});
route('DELETE', '/api/sellers/:id', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor exclui vendedores.');
  const seller = findOr404(db.sellers, params.id, 'Vendedor');
  const leadsCount = db.leads.filter((l) => l.sellerId === seller.id).length;
  const salesCount = db.sales.filter((s) => s.sellerId === seller.id).length;
  const hasHistory = leadsCount > 0 || salesCount > 0
    || db.surveys.some((x) => x.sellerId === seller.id)
    || db.activities.some((x) => x.sellerId === seller.id)
    || (db.commissions || []).some((x) => x.sellerId === seller.id);
  if (hasHistory) {
    // Com histórico, desliga em vez de apagar: perfil, leads, vendas e
    // histórico ficam salvos p/ recapitulação e redistribuição.
    if (seller.active !== false) seller.deactivatedAt = nowIso();
    seller.active = false;
    deactivateSellerLogin(seller.id);
    saveDb();
    audit('seller.deactivated', user, { sellerId: seller.id, leadsCount, salesCount });
    audit('access.deactivated', user, { sellerId: seller.id, via: 'seller' });
    return { ok: true, deactivated: true, leadsCount, salesCount };
  }
  db.sellers = db.sellers.filter((s) => s.id !== seller.id);
  deactivateSellerLogin(seller.id); // login vinculado cai junto
  saveDb();
  audit('seller.deleted', user, { sellerId: seller.id });
  audit('access.deactivated', user, { sellerId: seller.id, via: 'seller' });
  return { ok: true };
});

/** Redistribuição de leads em lote — só do gestor. Move os leads do
 *  vendedor de origem (ex.: desligado) para um vendedor ATIVO, com
 *  registro de origem em cada lead (sellerHistory + originalSellerId).
 *  Vendas, comissões e atividades históricas NÃO mudam de dono:
 *  ficam salvas no vendedor original p/ auditoria e folha. */
route('POST', '/api/sellers/:id/redistribute-leads', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor redistribui leads.');
  const from = findOr404(db.sellers, params.id, 'Vendedor');
  const toSellerId = str(body.toSellerId);
  const to = db.sellers.find((x) => x.id === toSellerId);
  if (!to) throw bad('Selecione o vendedor que vai receber os leads.');
  if (to.id === from.id) throw bad('Escolha um vendedor diferente do atual.');
  if (to.active === false) {
    throw bad('Este vendedor está desligado e não recebe leads. Escolha um vendedor ativo.');
  }
  let leads = db.leads.filter((l) => l.sellerId === from.id);
  if (body.leadIds !== undefined) {
    if (!Array.isArray(body.leadIds) || !body.leadIds.length || body.leadIds.length > 1000) {
      throw bad('Selecione pelo menos um lead para redistribuir.');
    }
    const wanted = new Set(body.leadIds.map((id) => str(id)));
    if (wanted.size !== body.leadIds.length) throw bad('Lead repetido na seleção.');
    leads = leads.filter((l) => wanted.has(l.id));
    if (leads.length !== wanted.size) {
      throw bad('Algum lead selecionado não pertence a este vendedor. Atualize a tela e tente de novo.');
    }
  }
  if (!leads.length) throw bad('Este vendedor não tem leads para redistribuir.');
  const reason = capStr(body.reason, 500, 'Motivo da redistribuição');
  const at = nowIso();
  for (const lead of leads) {
    if (!lead.originalSellerId) lead.originalSellerId = from.id;
    if (!Array.isArray(lead.sellerHistory)) lead.sellerHistory = [];
    lead.sellerHistory.push({
      fromSellerId: from.id, fromSellerName: from.name,
      toSellerId: to.id, toSellerName: to.name,
      byUserId: user.id, byName: user.name, at, reason: reason || '',
    });
    lead.sellerId = to.id;
    lead.updatedAt = at;
  }
  saveDb();
  return {
    ok: true, moved: leads.length,
    fromSellerId: from.id, fromSellerName: from.name,
    toSellerId: to.id, toSellerName: to.name,
    leadIds: leads.map((l) => l.id),
  };
});

route('POST', '/api/teams', (req, res, body) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor cadastra equipes.');
  const team = {
    id: uid(), name: capStr(body.name, 160, 'Nome da equipe'),
    goal: numField(body.goal, 'Meta da equipe') ?? 0,
    logo: imageOrNull(body.logo, 'Logo') ?? null,
  };
  if (!team.name) throw bad('Informe o nome da equipe.');
  db.teams.push(team);
  saveDb();
  return { status: 201, body: team };
});
route('PUT', '/api/teams/:id', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor edita equipes.');
  const team = findOr404(db.teams, params.id, 'Equipe');
  if (body.name !== undefined) team.name = capStr(body.name, 160, 'Nome da equipe');
  if (body.goal !== undefined) team.goal = numField(body.goal, 'Meta da equipe') ?? 0;
  const logo = imageOrNull(body.logo, 'Logo');
  if (logo !== undefined) team.logo = logo;
  if (!team.name) throw bad('Informe o nome da equipe.');
  saveDb();
  return team;
});
route('DELETE', '/api/teams/:id', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor exclui equipes.');
  const team = findOr404(db.teams, params.id, 'Equipe');
  db.teams = db.teams.filter((t) => t.id !== team.id);
  for (const s of db.sellers) if (s.teamId === team.id) s.teamId = null; // não apaga vendedores
  saveDb();
  audit('team.deleted', user, { teamId: team.id });
  return { ok: true };
});

route('POST', '/api/administradoras', (req, res, body) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor cadastra administradoras.');
  const name = capStr(body.name, 160, 'Nome da administradora');
  if (!name) throw bad('Informe o nome da administradora.');
  if (db.administradoras.some((a) => a.name.toLowerCase() === name.toLowerCase())) {
    throw new HttpError(409, 'Esta administradora já está cadastrada.');
  }
  const admin = {
    id: uid(), name, linear: body.linear === true,
    awardPrimary: body.awardPrimary === true,
  };
  /* Só uma principal da premiação por vez: marcar a nova desmarca a anterior. */
  if (admin.awardPrimary) {
    for (const other of db.administradoras) other.awardPrimary = false;
  }
  db.administradoras.push(admin);
  saveDb();
  return { status: 201, body: admin };
});
route('PUT', '/api/administradoras/:id', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor edita administradoras.');
  const admin = findOr404(db.administradoras, params.id, 'Administradora');
  if (body.name !== undefined) admin.name = capStr(body.name, 160, 'Nome da administradora');
  if (body.linear !== undefined) admin.linear = body.linear === true;
  if (body.awardPrimary !== undefined) admin.awardPrimary = body.awardPrimary === true;
  /* Só uma principal da premiação por vez: marcar esta desmarca as outras.
   * Renomear NÃO mexe na marca: o papel não depende mais do nome. */
  if (admin.awardPrimary) {
    for (const other of db.administradoras) {
      if (other.id !== admin.id) other.awardPrimary = false;
    }
  }
  if (!admin.name) throw bad('Informe o nome da administradora.');
  if (db.administradoras.some((a) => a.id !== admin.id
    && a.name.toLowerCase() === admin.name.toLowerCase())) {
    throw new HttpError(409, 'Esta administradora já está cadastrada.');
  }
  saveDb();
  return admin;
});
route('DELETE', '/api/administradoras/:id', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor exclui administradoras.');
  const admin = findOr404(db.administradoras, params.id, 'Administradora');
  const inUse = db.leads.some((l) => l.administradoraId === admin.id)
    || db.sales.some((s) => s.administradoraId === admin.id);
  if (inUse) throw new HttpError(409, 'Administradora em uso em leads/vendas; não pode ser excluída.');
  const wasAwardPrimary = admin.awardPrimary === true;
  db.administradoras = db.administradoras.filter((a) => a.id !== admin.id);
  if (db.commissionSettings) delete db.commissionSettings[admin.id];
  saveDb();
  audit('administradora.deleted', user, {
    administradoraId: admin.id, wasAwardPrimary,
  });
  return { ok: true };
});

route('POST', '/api/users', (req, res, body) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor cria acessos.');
  const data = validateNewAccount(body, { requireRoleField: true });
  const created = {
    id: uid(), name: data.name, email: data.email, ...hashPassword(data.password),
    role: data.role, sellerId: data.sellerId, photo: null, active: true, createdAt: nowIso(),
  };
  db.users.push(created);
  saveDb();
  audit('access.created', user, {
    targetUserId: created.id, targetRole: created.role, email: created.email,
  });
  return { status: 201, body: publicUser(created) };
});
route('PUT', '/api/users/:id', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor edita acessos.');
  const target = findOr404(db.users, params.id, 'Acesso');
  const targetWasActive = target.active !== false;
  const targetRoleBefore = target.role;
  if (body.name !== undefined) target.name = capStr(body.name, 160, 'Nome') || target.name;
  if (body.email !== undefined) {
    const email = capStr(body.email, 254, 'E-mail').toLowerCase();
    if (!validEmail(email)) throw bad('E-mail inválido.');
    if (db.users.some((u) => u.id !== target.id && u.email === email)) {
      throw new HttpError(409, 'Já existe um acesso com este e-mail.');
    }
    target.email = email;
  }
  if (body.role !== undefined) target.role = enumOr(body.role, ROLES, target.role, 'Perfil');
  if (body.sellerId !== undefined) target.sellerId = str(body.sellerId) || null;
  assertSellerLink(target.role, target.sellerId, target.id);
  if (body.active !== undefined) target.active = bool(body.active, target.active);
  // Proteções: não se trancar para fora nem deixar a empresa sem gestor ativo.
  const activeGestores = db.users.filter((u) => u.role === 'gestor' && u.active);
  if (activeGestores.length === 0) throw bad('É preciso manter pelo menos um gestor ativo.');
  if (target.id === user.id && (!target.active || target.role !== 'gestor')) {
    throw bad('Você não pode desativar nem rebaixar o seu próprio acesso de gestor.');
  }
  const passwordReset = body.password !== undefined && body.password !== '';
  if (passwordReset) {
    validateNewPassword(body.password);
    Object.assign(target, hashPassword(body.password));
    db.sessions = db.sessions.filter((s) => s.userId !== target.id);
  }
  if (!target.active) db.sessions = db.sessions.filter((s) => s.userId !== target.id);
  saveDb();
  audit('access.updated', user, {
    targetUserId: target.id, targetRole: target.role,
    roleChanged: targetRoleBefore !== target.role,
    active: target.active !== false, passwordReset,
  });
  if (targetWasActive && !target.active) {
    audit('access.deactivated', user, { targetUserId: target.id, via: 'user' });
  }
  return publicUser(target);
});

route('PUT', '/api/settings', (req, res, body) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor altera as configurações.');
  if (body.companyName !== undefined) {
    const name = str(body.companyName).trim();
    if (!name || name.length > 120) throw bad('Informe o nome da empresa (até 120 caracteres).');
    db.settings.companyName = name;
  }
  if (body.companyGoal !== undefined) {
    const goal = numField(body.companyGoal, 'Meta da empresa');
    if (!(goal > 0)) throw bad('Informe uma meta da empresa maior que zero.');
    db.settings.companyGoal = goal;
  }
  saveDb();
  return db.settings;
});

// Comissões -----------------------------------------------------------------
/** Grade ÚNICA por administradora: base + cronograma por código 1–7,
 *  válido para todos os segmentos e totalmente editável (percentuais
 *  livres por parcela; total recalcula, sem travar em 4,50% — cada
 *  representante tem a sua comissão). Só o gestor cadastra. Aceita
 *  schedules {1..7:[...]}, o formato antigo por segmento (a primeira
 *  grade vence) ou rates antigas (percentual único vira parcela
 *  única). Salvar recalcula as parcelas previstas. */
route('PUT', '/api/commission-settings', (req, res, body) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor cadastra a grade de comissão.');
  const administradoraId = str(body.administradoraId);
  if (!administradoraId || !db.administradoras.some((a) => a.id === administradoraId)) {
    throw bad('Selecione a administradora da grade de comissão.');
  }
  const current = commissionConfigFor(administradoraId);
  const base = body.base === undefined ? current.base
    : enumOr(body.base, COMMISSION_BASES, null, 'Base de cálculo');
  if (!base) throw bad('Base de cálculo inválida. Escolha carta total ou carta líquida.');
  const periodicity = body.periodicity === undefined ? current.periodicity
    : enumOr(body.periodicity, COMMISSION_PERIODICITIES, null, 'Periodicidade');
  if (!periodicity) throw bad('Periodicidade inválida. Escolha semanal ou mensal.');
  /* Imposto do CNPJ: editável por administradora, padrão 6%.
     Apagar o campo repõe os 6%; zero desliga o desconto. */
  const taxInput = body.taxPercent === undefined ? current.taxPercent
    : numField(body.taxPercent, 'Imposto do CNPJ (%)', { max: 100 });
  const taxPercent = taxInput === null ? DEFAULT_TAX_PERCENT : round4(taxInput);
  let schedules = cloneSchedules(current.schedules);
  if (body.schedules !== undefined) {
    if (!body.schedules || typeof body.schedules !== 'object' || Array.isArray(body.schedules)) {
      throw bad('Grade de comissão inválida.');
    }
    /* Formato novo {1..7:[...]} ou antigo por segmento: no antigo, a
       primeira grade com cronograma no código é a que vale. */
    const incoming = {};
    for (let code = 1; code <= 7; code++) {
      if (body.schedules[code] !== undefined) { incoming[code] = body.schedules[code]; continue; }
      for (const group of LEGACY_COMMISSION_GROUPS) {
        const g = body.schedules[group];
        if (g && typeof g === 'object' && !Array.isArray(g)
          && Array.isArray(g[code]) && g[code].length) {
          incoming[code] = g[code]; break;
        }
      }
    }
    for (let code = 1; code <= 7; code++) {
      if (incoming[code] === undefined) continue;
      if (!Array.isArray(incoming[code]) || incoming[code].length > 36) {
        throw bad(`Cronograma do Código ${code} inválido (máximo 36 parcelas).`);
      }
      const list = incoming[code].map((v) => {
        const value = numField(v, `Percentual do Código ${code}`, { max: 100 });
        return value === null ? 0 : round4(value);
      });
      while (list.length && list[list.length - 1] === 0) list.pop();
      if (scheduleSum(list) > 100) {
        throw bad(`Cronograma do Código ${code} soma mais de 100%. Confira os percentuais.`);
      }
      schedules[code] = list;
    }
  } else if (body.rates !== undefined) {
    const rawRates = body.rates && typeof body.rates === 'object' && !Array.isArray(body.rates)
      ? body.rates : {};
    for (let code = 1; code <= 7; code++) {
      if (rawRates[code] === undefined) continue;
      const value = numField(rawRates[code], `Percentual do Código ${code}`, { max: 100 });
      schedules[code] = value === null || value === 0 ? [] : [round4(value)];
    }
  }
  let award = current.award;
  if (body.award !== undefined) {
    if (!body.award || typeof body.award !== 'object' || Array.isArray(body.award)) {
      throw bad('Premiação inválida.');
    }
    const adm = db.administradoras.find((a) => a.id === administradoraId);
    const minSold = body.award.minSold === undefined ? award.minSold
      : numField(body.award.minSold, 'Meta mínima da premiação');
    const minimumWage = body.award.minimumWage === undefined ? award.minimumWage
      : numField(body.award.minimumWage, 'Salário mínimo');
    const awardPercent = body.award.awardPercent === undefined ? award.awardPercent
      : numField(body.award.awardPercent, 'Percentual de premiação (%)', { max: 100 });
    const linearBonusPercent = body.award.linearBonusPercent === undefined
      ? award.linearBonusPercent
      : numField(body.award.linearBonusPercent, 'Gratificação linear (%)', { max: 100 });
    award = normalizeAward({ minSold, minimumWage, awardPercent, linearBonusPercent }, adm);
    /* normalizeAward repõe o padrão da principal se vier null explícito
       p/ meta/salário; respeitar apagar só nas outras administradoras. */
    if (!isAwardPrimaryAdm(adm)) {
      if (body.award.minSold !== undefined) award.minSold = minSold;
      if (body.award.minimumWage !== undefined) award.minimumWage = minimumWage;
      if (body.award.awardPercent !== undefined) award.awardPercent = awardPercent;
      if (body.award.linearBonusPercent !== undefined) award.linearBonusPercent = linearBonusPercent;
    }
  }
  if (!db.commissionSettings || typeof db.commissionSettings !== 'object') {
    db.commissionSettings = {};
  }
  db.commissionSettings[administradoraId] = { base, periodicity, taxPercent, award, schedules };
  db.commissionSettings = normalizeCommissionSettings(db.commissionSettings);
  const recalculated = recalcPendingCommissions();
  saveDb();
  return {
    commissionSettings: normalizeCommissionSettings(db.commissionSettings),
    recalculated,
  };
});
/** Data da marcação (recebida/paga): hoje por padrão, nunca futura. */
function commissionDate(body) {
  const date = body && body.date !== undefined && body.date !== null && body.date !== ''
    ? capStr(body.date, 10, 'Data') : todaySP();
  if (!isDateStr(date)) throw bad('Data inválida.');
  if (date > todaySP()) throw bad('A data não pode ser futura.');
  return date;
}
/** Parcelas alvo de uma marcação: body.installment = uma parcela;
 *  sem ele, todas as do status esperado (compatibilidade). */
function commissionInstallmentTargets(commission, body, expected, actionLabel) {
  withSellerShare(commission);
  const list = commission.installments || [];
  if (body && body.installment !== undefined && body.installment !== null && body.installment !== '') {
    const n = Number(body.installment);
    const inst = list.find((i) => i.n === n);
    if (!inst) throw notFound('Parcela de comissão');
    if (inst.status !== expected) {
      throw new HttpError(409,
        `A ${n}ª parcela de comissão não está ${actionLabel}. Atualize a tela e tente de novo.`);
    }
    return [inst];
  }
  const targets = list.filter((i) => i.status === expected);
  if (!targets.length) {
    throw new HttpError(409,
      `Nenhuma parcela de comissão está ${actionLabel}. Atualize a tela e tente de novo.`);
  }
  return targets;
}
route('POST', '/api/commissions/:id/receive', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'],
    'Comissões são só do gestor. Administrativo e vendedor não têm acesso.');
  const commission = findOr404(db.commissions || [], params.id, 'Comissão');
  if (commission.status === 'cancelada') {
    throw new HttpError(409, 'Esta comissão foi cancelada e não pode ser marcada como recebida.');
  }
  if (commission.amount === null || commission.amount === undefined) {
    throw new HttpError(409,
      'Esta comissão ainda não tem valor. Cadastre a grade do código '
      + '(e confira o código da venda) antes de marcar como recebida.');
  }
  const targets = commissionInstallmentTargets(commission, body, 'prevista', 'prevista para receber');
  const receivedAt = commissionDate(body);
  const approvedAt = dateInSP(commission.createdAt);
  const earliest = [commission.saleDate, approvedAt].filter(isDateStr).sort().pop();
  if (earliest && receivedAt < earliest) {
    throw bad('A data de recebimento não pode ser anterior à venda aprovada.');
  }
  for (const inst of targets) {
    inst.status = 'recebida';
    inst.receivedAt = receivedAt;
    inst.receivedBy = user.id;
  }
  syncCommissionFromInstallments(commission);
  commission.updatedAt = nowIso();
  saveDb();
  return commission;
});
route('POST', '/api/commissions/:id/pay', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'],
    'Comissões são só do gestor. Administrativo e vendedor não têm acesso.');
  const commission = findOr404(db.commissions || [], params.id, 'Comissão');
  if (commission.status === 'cancelada') {
    throw new HttpError(409, 'Esta comissão foi cancelada e não pode ser paga.');
  }
  if (commission.amount === null || commission.amount === undefined) {
    throw new HttpError(409,
      'Esta comissão ainda não tem valor. Cadastre a grade do código '
      + '(e confira o código da venda) antes de pagar ao vendedor.');
  }
  let targets;
  try {
    targets = commissionInstallmentTargets(commission, body, 'recebida', 'recebida aguardando pagamento');
  } catch (err) {
    if (err.status === 409) {
      throw new HttpError(409,
        'Marque primeiro como recebida da administradora; depois pague ao vendedor.');
    }
    throw err;
  }
  const paidAt = commissionDate(body);
  if (targets.some((i) => i.receivedAt && paidAt < i.receivedAt)) {
    throw bad('A data do pagamento ao vendedor não pode ser anterior ao recebimento.');
  }
  for (const inst of targets) {
    inst.status = 'paga';
    inst.paidAt = paidAt;
    inst.paidBy = user.id;
  }
  syncCommissionFromInstallments(commission);
  commission.updatedAt = nowIso();
  saveDb();
  return commission;
});
/** Antecipar parcela prevista (ex.: parcela embutida no cliente):
 *  só o gestor, com motivo; muda a data/semana prevista no borderô.
 *  Aceita date (novo) ou month (compatibilidade). */
route('POST', '/api/commissions/:id/installments/:n/anticipate', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor antecipa parcela de comissão.');
  const commission = findOr404(db.commissions || [], params.id, 'Comissão');
  if (commission.status === 'cancelada') {
    throw new HttpError(409, 'Comissão cancelada não pode ser antecipada.');
  }
  const reason = capStr(body.reason, 2000, 'Motivo da antecipação');
  if (!reason) throw bad('Informe o motivo da antecipação da parcela.');
  const [inst] = commissionInstallmentTargets(
    commission, { installment: params.n }, 'prevista', 'prevista para antecipar');
  let date = str(body.date);
  if (!date && body.month) {
    if (!isMonthStr(str(body.month))) throw bad('Mês da antecipação inválido. Use o formato AAAA-MM.');
    /* Compatibilidade mensal: mês da venda antecipa p/ a data da venda. */
    date = commission.saleDate && str(body.month) === commission.saleDate.slice(0, 7)
      ? commission.saleDate : `${str(body.month)}-01`;
  }
  if (!date) date = todaySP();
  if (!isDateStr(date)) throw bad('Data da antecipação inválida.');
  const saleDate = isDateStr(commission.saleDate) ? commission.saleDate
    : (commission.month ? `${commission.month}-01` : '');
  if (saleDate && date < saleDate) throw bad('A antecipação não pode ser para antes da venda.');
  if (inst.dueDate && date >= inst.dueDate) {
    throw bad('Escolha uma data anterior à prevista para antecipar esta parcela.');
  }
  if (!inst.originalDueDate) inst.originalDueDate = inst.dueDate || null;
  if (!inst.originalDueMonth) inst.originalDueMonth = inst.dueMonth;
  inst.dueDate = date;
  inst.dueMonth = date.slice(0, 7);
  inst.anticipated = true;
  inst.anticipationReason = reason;
  inst.anticipatedAt = nowIso();
  inst.anticipatedBy = user.id;
  commission.updatedAt = nowIso();
  saveDb();
  return commission;
});
/** Desfazer marcação errada: só o gestor. Com body.installment desfaz
 *  uma parcela; sem ele, um passo para trás na comissão inteira. */
route('POST', '/api/commissions/:id/undo', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor pode desfazer a marcação de uma comissão.');
  const commission = findOr404(db.commissions || [], params.id, 'Comissão');
  if (commission.status === 'cancelada') {
    throw new HttpError(409,
      'Esta comissão foi cancelada; a marcação dela não pode ser desfeita. Reaprove a venda para gerar comissão nova.');
  }
  withSellerShare(commission);
  const list = commission.installments || [];
  const undoOne = (inst) => {
    if (inst.status === 'paga') {
      inst.status = 'recebida'; inst.paidAt = null; inst.paidBy = null;
    } else if (inst.status === 'recebida') {
      inst.status = 'prevista'; inst.receivedAt = null; inst.receivedBy = null;
    } else {
      throw new HttpError(409, 'Esta parcela não tem marcação para desfazer.');
    }
  };
  if (body && body.installment !== undefined && body.installment !== null && body.installment !== '') {
    const inst = list.find((i) => i.n === Number(body.installment));
    if (!inst) throw notFound('Parcela de comissão');
    undoOne(inst);
  } else if (list.some((i) => i.status === 'paga')) {
    for (const inst of list.filter((i) => i.status === 'paga')) undoOne(inst);
  } else if (list.some((i) => i.status === 'recebida')) {
    for (const inst of list.filter((i) => i.status === 'recebida')) undoOne(inst);
  } else {
    throw new HttpError(409, 'Esta comissão não tem marcação para desfazer.');
  }
  syncCommissionFromInstallments(commission);
  /* Voltou tudo a prevista: recalcula pela grade vigente. */
  if (commission.status === 'a_receber' && !commission.isAdjustment) {
    const sale = db.sales.find((x) => x.id === commission.saleId);
    if (sale && !sale.isTest && sale.status === 'aprovada') {
      applyCommissionCalc(commission, sale);
    }
  }
  commission.updatedAt = nowIso();
  saveDb();
  return commission;
});


/* ============================================================
   BORDERÔ — SÓ DO GESTOR (correção do Flavio em 2026-12-12)
   Administrativo e vendedor não veem a aba e o servidor recusa
   (403) borderô da empresa, folha do vendedor, repasse, ajuste
   manual e pagamento em lote. Comissões também é só do gestor.
   ============================================================ */
function requireGestorBordero(user) {
  requireRole(user, ['gestor'],
    'O borderô é só do gestor. Administrativo e vendedor não têm acesso.');
}
/** Linha do borderô/folha = uma PARCELA de recebimento da comissão. */
function borderoRow(c, inst) {
  withSellerShare(c);
  const lead = db.leads.find((l) => l.id === c.leadId);
  const seller = db.sellers.find((x) => x.id === c.sellerId);
  const status = inst.status === 'prevista' ? 'a_receber' : inst.status;
  return {
    id: `${c.id}:${inst.n}`, commissionId: c.id, saleId: c.saleId,
    sellerId: c.sellerId,
    sellerName: seller ? seller.name : '—',
    teamId: c.teamId || (seller ? seller.teamId : null),
    clientName: (lead && lead.name) || c.clientName || 'Cliente',
    administradoraId: c.administradoraId,
    administradoraName: c.administradoraName || '',
    group: c.group || '', quota: c.quota || '', code: c.code || null,
    segment: c.segment,
    cardTotal: c.cardTotal, cardNet: c.cardNet,
    baseType: c.baseType, baseValue: c.baseValue,
    percent: inst.percent, totalPercent: c.percent,
    /* amount = bruta da parcela; imposto/líquida explícitos. */
    amount: inst.amount, grossAmount: inst.amount,
    taxPercent: inst.taxPercent !== undefined && inst.taxPercent !== null
      ? inst.taxPercent : c.taxPercent,
    taxAmount: inst.taxAmount !== undefined && inst.taxAmount !== null
      ? inst.taxAmount : taxForAmount(inst.amount, c.taxPercent),
    netAmount: inst.netAmount !== undefined && inst.netAmount !== null
      ? inst.netAmount : netForAmount(inst.amount, c.taxPercent),
    commissionAmount: c.amount, commissionGrossAmount: c.amount,
    commissionTaxAmount: c.taxAmount !== undefined && c.taxAmount !== null
      ? c.taxAmount : taxForAmount(c.amount, c.taxPercent),
    commissionNetAmount: c.netAmount !== undefined && c.netAmount !== null
      ? c.netAmount : netForAmount(c.amount, c.taxPercent),
    sellerPercent: c.sellerPercent, sellerAmount: inst.sellerAmount,
    status, installmentStatus: inst.status,
    installment: inst.n,
    installmentCount: (c.installments || []).length,
    periodicity: c.periodicity || 'mensal',
    dueDate: inst.dueDate || (inst.dueMonth ? `${inst.dueMonth}-01` : c.saleDate || ''),
    dueMonth: inst.dueMonth || c.month, month: inst.dueMonth || c.month,
    saleDate: c.saleDate, saleMonth: c.month,
    receivedAt: inst.receivedAt, paidAt: inst.paidAt,
    anticipated: !!inst.anticipated,
    originalDueDate: inst.originalDueDate || null,
    originalDueMonth: inst.originalDueMonth || null,
    anticipationReason: inst.anticipationReason || '',
    isAdjustment: !!c.isAdjustment,
    adjustmentReason: c.adjustmentReason || '',
    manualAmount: !!c.manualAmount,
    /* Lançamento automático: parcela já entra no borderô da
     * semana na aprovação; pronta p/ enviar só após a assembleia
     * confirmada. Ajuste manual do gestor não depende de assembleia. */
    ...(() => {
      const sale = db.sales.find((x) => x.id === c.saleId);
      const assembly = sale ? assemblyOf(sale) : emptyAssembly();
      const confirmed = c.isAdjustment ? true : assemblyConfirmed(sale);
      return {
        assemblyDate: assembly.date,
        assemblyConfirmed: confirmed,
        assemblyConfirmedAt: assembly.confirmedAt,
        assemblyConfirmedByName: assembly.confirmedByName,
        borderoStatus: confirmed ? 'pronto_para_enviar' : 'aguardando_assembleia',
      };
    })(),
  };
}
function borderoFilter(query) {
  const month = str(query.get('month')).slice(0, 7);
  const allMonths = query.get('allMonths') === '1';
  const rawPeriod = str(query.get('period'));
  const periodType = ['semana', 'mes', 'todos'].includes(rawPeriod)
    ? rawPeriod : (allMonths ? 'todos' : 'mes');
  const weekRaw = str(query.get('week'));
  const weekStart = weekStartMonday(isDateStr(weekRaw) ? weekRaw : todaySP());
  return {
    periodType,
    week: weekStart, weekStart, weekEnd: addDays(weekStart, 6),
    month: /^\d{4}-\d{2}$/.test(month) ? month : todaySP().slice(0, 7),
    allMonths: periodType === 'todos',
    sellerId: str(query.get('sellerId')),
    teamId: str(query.get('teamId')),
    administradoraId: str(query.get('administradoraId')),
    code: str(query.get('code')),
    status: str(query.get('status')),
  };
}
function commissionMatchesBordero(c, f) {
  const teamId = c.teamId
    || ((db.sellers.find((x) => x.id === c.sellerId) || {}).teamId || null);
  return (!f.sellerId || c.sellerId === f.sellerId)
    && (!f.teamId || teamId === f.teamId)
    && (!f.administradoraId || c.administradoraId === f.administradoraId)
    && (!f.code || String(c.code || '') === f.code);
}
function dateInBorderoPeriod(dateStr, f) {
  if (f.periodType === 'todos') return true;
  const date = isDateStr(dateStr) ? dateStr : '';
  if (!date) return false;
  if (f.periodType === 'semana') return date >= f.weekStart && date <= f.weekEnd;
  return date.slice(0, 7) === f.month;
}
/** Parcelas do período: semana = dueDate segunda a domingo; mês =
 *  mês previsto; salvo pagas da folha, que usam o pagamento. */
function borderoRows(f, { paidByPaidMonth = false } = {}) {
  const rows = [];
  for (const c of db.commissions || []) {
    if (c.status === 'cancelada' || !commissionMatchesBordero(c, f)) continue;
    withSellerShare(c);
    for (const inst of c.installments || []) {
      if (inst.status === 'cancelada') continue;
      const row = borderoRow(c, inst);
      const rowDate = paidByPaidMonth && inst.status === 'paga' && inst.paidAt
        ? inst.paidAt : row.dueDate;
      if (!dateInBorderoPeriod(rowDate, f)) continue;
      if (f.status && row.status !== f.status) continue;
      rows.push(row);
    }
  }
  return rows.sort((a, b) => a.sellerName.localeCompare(b.sellerName, 'pt-BR')
    || String(a.dueDate || '').localeCompare(String(b.dueDate || ''))
    || a.clientName.localeCompare(b.clientName, 'pt-BR')
    || a.installment - b.installment);
}
const sumRows = (rows, key) => round2(rows.reduce((t, r) => t + (Number(r[key]) || 0), 0));
/** Cartas somadas uma vez por venda (parcelas não duplicam a carta). */
function distinctCardTotal(rows) {
  const seen = new Map();
  for (const r of rows) if (!seen.has(r.saleId)) seen.set(r.saleId, Number(r.cardTotal) || 0);
  return round2([...seen.values()].reduce((t, v) => t + v, 0));
}
function borderoSemValor(f) {
  return (db.commissions || []).filter((c) => c.status !== 'cancelada'
    && (c.amount === null || c.amount === undefined)
    && commissionMatchesBordero(c, f)
    && dateInBorderoPeriod(c.saleDate || (c.month ? `${c.month}-01` : ''), f)
    && (!f.status || f.status === 'a_receber'));
}


/** Checklist de conferência do borderô — cuidado do Flavio: não
 *  mandar borderô errado para a Promove, senão atrasa o pagamento
 *  dele e dos funcionários. Confere vendas aprovadas, código,
 *  carta, percentual, bruta, imposto (padrão 6%), líquida, semana,
 *  duplicidades e comissão sem valor. Item bloqueante impede
 *  gerar/enviar (PDF/CSV) até corrigir ou o gestor liberar com
 *  motivo editável registrado; o selo "conferido pelo gestor" com
 *  data vale só para aquela fotografia do borderô (fingerprint):
 *  se qualquer valor/linha mudar, o selo caduca e confere de novo.
 *  Só gestor vê e sela. */
function borderoFilterSignature(f) {
  return JSON.stringify({
    periodType: f.periodType, weekStart: f.weekStart, month: f.month,
    sellerId: f.sellerId, teamId: f.teamId,
    administradoraId: f.administradoraId, code: f.code, status: f.status,
  });
}
function borderoFingerprint(f, rows, semValor) {
  const payload = {
    filter: borderoFilterSignature(f),
    rows: rows.map((r) => [r.id, r.saleId, r.sellerId, r.administradoraId,
      r.group, r.quota, r.code, r.cardTotal, r.baseValue, r.percent,
      r.totalPercent, r.grossAmount, r.taxPercent, r.taxAmount,
      r.netAmount, r.sellerAmount, r.installmentStatus, r.dueDate,
      r.anticipated ? 1 : 0, r.assemblyDate || '',
      r.assemblyConfirmed ? 1 : 0, r.clientName || '', r.sellerName || '',
      r.administradoraName || '', r.teamName || '',
      r.anticipationReason || '', r.receivedAt || '', r.paidAt || '']),
    semValor: semValor.map((c) => c.id).sort(),
  };
  return crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex');
}
function borderoChecklist(f, rows, semValor) {
  const items = [];
  const add = (key, label, ok, detail, blocking = true) => {
    items.push({ key, label, ok: !!ok, detail: detail || '',
      blocking: !!blocking, severity: ok ? 'ok' : (blocking ? 'bloqueio' : 'alerta') });
  };
  const names = (list) => [...new Set(list.map((r) => r.clientName || 'Cliente'))]
    .slice(0, 5).join(', ');
  const saleOf = (r) => db.sales.find((x) => x.id === r.saleId);
  add('parcelas', 'Parcelas no borderô', rows.length > 0,
    rows.length ? `${rows.length} parcela(s) de ${new Set(rows.map((r) => r.saleId)).size} venda(s).`
      : 'Nenhuma parcela com valor neste filtro: nada para enviar.');
  const naoAprovadas = rows.filter((r) => {
    const sale = saleOf(r);
    return !sale || sale.isTest || sale.status !== 'aprovada';
  });
  add('vendas_aprovadas', 'Vendas aprovadas pelo administrativo',
    naoAprovadas.length === 0,
    naoAprovadas.length
      ? `Venda não aprovada/de teste no borderô: ${names(naoAprovadas)}.`
      : 'Todas as vendas estão aprovadas (venda de teste fora).');
  const aguardandoAssembleia = rows.filter((r) => !r.assemblyConfirmed);
  add('assembleia', 'Assembleia confirmada (cliente checado)',
    aguardandoAssembleia.length === 0,
    aguardandoAssembleia.length
      ? `Aguardando assembleia: ${names(aguardandoAssembleia)}. `
        + 'A parcela já lançou automática no borderô da semana como prevista; '
        + 'confirme a data da assembleia no Administrativo para ficar pronta para enviar.'
      : 'Todas as vendas já passaram pela assembleia confirmada: borderô pronto para enviar.');
  const semCodigo = rows.filter((r) => !(r.code >= 1 && r.code <= 7));
  add('codigo', 'Código 1–7 em todas as parcelas', semCodigo.length === 0,
    semCodigo.length ? `Sem código válido: ${names(semCodigo)}. Edite a venda e informe o código.`
      : 'Todas com código da tabela/comissão.');
  const semCarta = rows.filter((r) => !(Number(r.cardTotal) > 0)
    || !(Number(r.baseValue) > 0));
  add('carta', 'Carta vendida e base de cálculo', semCarta.length === 0,
    semCarta.length ? `Carta/base zerada: ${names(semCarta)}.`
      : 'Carta total e base conferidas em todas.');
  const semPercentual = rows.filter((r) => !r.isAdjustment
    && (!(Number(r.percent) > 0) || !(Number(r.totalPercent) > 0)
      || Number(r.totalPercent) > 100));
  add('percentual', 'Percentual da grade', semPercentual.length === 0,
    semPercentual.length ? `Percentual faltando/inválido: ${names(semPercentual)}. Cadastre a grade na aba Comissões.`
      : 'Percentual da parcela e total da grade presentes.');
  const brutaErrada = rows.filter((r) => {
    if (r.grossAmount === null || r.grossAmount === undefined
      || Number(r.grossAmount) === 0) return true;
    if (r.isAdjustment || r.manualAmount) return false;
    const expected = round2(Number(r.baseValue) * Number(r.percent) / 100);
    return Math.abs(expected - Number(r.grossAmount)) > 0.10;
  });
  add('bruta', 'Comissão bruta (base × percentual)', brutaErrada.length === 0,
    brutaErrada.length ? `Bruta não bate com base × percentual: ${names(brutaErrada)}.`
      : 'Bruta confere com a base e o percentual da grade.');
  const impostoErrado = rows.filter((r) => {
    const pctTax = num(r.taxPercent);
    if (pctTax === null || pctTax < 0 || pctTax > 100) return true;
    if (r.taxAmount === null || r.taxAmount === undefined) return true;
    const expected = round2(Number(r.grossAmount) * pctTax / 100);
    return Math.abs(expected - Number(r.taxAmount)) > 0.10;
  });
  const taxPercents = [...new Set(rows.map((r) => num(r.taxPercent)))];
  add('imposto', 'Imposto do CNPJ descontado (padrão 6%)',
    impostoErrado.length === 0,
    impostoErrado.length ? `Imposto faltando ou não bate: ${names(impostoErrado)}.`
      : `Desconto aplicado: ${taxPercents.map((v) => `${String(v).replace('.', ',')}%`).join(', ')}.`);
  if (rows.length && taxPercents.some((v) => v !== DEFAULT_TAX_PERCENT)) {
    add('imposto_fora_padrao', 'Imposto diferente dos 6% padrão', false,
      'Há administradora com imposto editado diferente de 6%. Confirme se é isso mesmo antes de enviar.',
      false);
  }
  const liquidaErrada = rows.filter((r) => r.netAmount === null
    || r.netAmount === undefined
    || Math.abs(round2(Number(r.grossAmount) - Number(r.taxAmount))
      - Number(r.netAmount)) > 0.02);
  add('liquida', 'Líquida a receber (bruta − imposto)',
    liquidaErrada.length === 0,
    liquidaErrada.length ? `Líquida não bate: ${names(liquidaErrada)}.`
      : 'Líquida é o que a empresa paga ao representante.');
  const adms = [...new Set(rows.map((r) => r.administradoraId))];
  add('administradora_unica', 'Uma administradora por borderô', adms.length <= 1,
    adms.length > 1
      ? 'Borderô mistura administradoras. Filtre uma só antes de enviar (ex.: só Promove).'
      : (rows.length ? `Administradora: ${rows[0].administradoraName || '—'}.` : 'Sem parcelas.'));
  const isAwardPrimaryRows = rows.length > 0 && rows.every((r) => isAwardPrimaryAdm(
    db.administradoras.find((a) => a.id === r.administradoraId)));
  const awardPrimaryAdm = db.administradoras.find((a) => isAwardPrimaryAdm(a));
  const foraSemana = f.periodType === 'semana'
    ? rows.filter((r) => r.dueDate < f.weekStart || r.dueDate > f.weekEnd) : [];
  add('semana', 'Semana/período do pagamento',
    foraSemana.length === 0 && !(isAwardPrimaryRows && f.periodType !== 'semana'),
    isAwardPrimaryRows && f.periodType !== 'semana'
      ? `${awardPrimaryAdm ? awardPrimaryAdm.name : 'A administradora principal'} `
        + 'paga semanalmente: selecione o período Semana antes de enviar.'
      : f.periodType === 'semana'
        ? `Semana de ${f.weekStart} a ${f.weekEnd} (segunda a domingo).`
        : f.periodType === 'mes' ? `Mês previsto ${f.month}.` : 'Todos os períodos selecionados.');
  const seen = new Map();
  const duplicadas = [];
  for (const r of rows) {
    const keys = [`parcela:${r.id}`];
    if (!r.isAdjustment) {
      keys.push(`venda:${r.saleId}:${r.installment}`);
      if (r.group && r.quota) {
        keys.push(`cota:${r.administradoraId}:${String(r.group).trim().toUpperCase().replace(/^0+(?=\d)/, '')}:${String(r.quota).trim().toUpperCase().replace(/^0+(?=\d)/, '')}:${r.installment}`);
      }
    }
    for (const key of keys) {
      if (seen.has(key) && seen.get(key) !== r.id) duplicadas.push(r);
      else seen.set(key, r.id);
    }
  }
  add('duplicidades', 'Sem duplicidades', duplicadas.length === 0,
    duplicadas.length ? `Parcela/cota duplicada: ${names(duplicadas)}.`
      : 'Nenhuma parcela, venda ou grupo/cota duplicados.');
  add('sem_valor', 'Sem comissão sem valor', semValor.length === 0,
    semValor.length
      ? `${semValor.length} comissão(ões) sem grade/código ficaram fora: `
        + semValor.slice(0, 5).map((c) => c.clientName || 'Cliente').join(', ')
        + '. Cadastre a grade/código ou libere com motivo registrado.'
      : 'Nenhuma comissão sem valor fora do borderô.');
  const semDados = rows.filter((r) => !r.clientName || !r.sellerName
    || r.sellerName === '—' || !r.group || !r.quota);
  add('dados', 'Cliente, vendedor, grupo e cota', semDados.length === 0,
    semDados.length ? `Falta cliente/vendedor/grupo/cota: ${names(semDados)}.`
      : 'Identificação completa para a administradora conferir.');
  const antecipadaSemMotivo = rows.filter((r) => r.anticipated
    && !str(r.anticipationReason));
  add('antecipacao', 'Antecipações com motivo', antecipadaSemMotivo.length === 0,
    antecipadaSemMotivo.length
      ? `Parcela antecipada sem motivo: ${names(antecipadaSemMotivo)}.`
      : 'Antecipações (se houver) estão justificadas.');
  const manuais = rows.filter((r) => r.manualAmount || r.isAdjustment);
  if (manuais.length) {
    add('ajustes_manuais', 'Ajustes manuais no borderô', false,
      `${manuais.length} parcela(s) com valor ajustado pelo gestor/diferença: ${names(manuais)}. Confira o motivo antes de enviar.`,
      false);
  }
  const blockers = items.filter((i) => !i.ok && i.blocking);
  const warnings = items.filter((i) => !i.ok && !i.blocking);
  return {
    items, blockers, warnings,
    ready: blockers.length === 0 && rows.length > 0,
    fingerprint: borderoFingerprint(f, rows, semValor),
  };
}
function borderoSealFor(f, checklist) {
  const checks = Array.isArray(db.borderoChecks) ? db.borderoChecks : [];
  const signature = borderoFilterSignature(f);
  const seal = [...checks].reverse()
    .find((c) => c.fingerprint === checklist.fingerprint) || null;
  const stale = !seal ? ([...checks].reverse()
    .find((c) => c.filterSignature === signature) || null) : null;
  return { seal, staleSeal: stale };
}

/** Borderô da empresa no período: parcelas previstas e recebidas
 *  (e pagas) com vencimento no mês, subtotal por vendedor. */
route('GET', '/api/bordero', (req, res, body, params, query) => {
  const user = requireUser(req);
  requireGestorBordero(user);
  const f = borderoFilter(query);
  const rows = borderoRows(f).filter((r) => r.amount !== null && r.amount !== undefined);
  const semValor = borderoSemValor(f);
  const bySeller = new Map();
  for (const r of rows) {
    const g = bySeller.get(r.sellerId) || {
      sellerId: r.sellerId, sellerName: r.sellerName, rows: [],
      cardTotal: 0, amount: 0, grossAmount: 0, taxAmount: 0, netAmount: 0,
      sellerAmount: 0,
      previstas: 0, previstasTax: 0, previstasNet: 0,
      recebidas: 0, recebidasTax: 0, recebidasNet: 0,
      pagas: 0, pagasTax: 0, pagasNet: 0, sales: 0,
    };
    g.rows.push(r);
    g.amount = round2(g.amount + (Number(r.amount) || 0));
    g.grossAmount = g.amount;
    g.taxAmount = round2(g.taxAmount + (Number(r.taxAmount) || 0));
    g.netAmount = round2(g.netAmount + (Number(r.netAmount) || 0));
    g.sellerAmount = round2(g.sellerAmount + (Number(r.sellerAmount) || 0));
    if (r.installmentStatus === 'prevista') {
      g.previstas = round2(g.previstas + r.amount);
      g.previstasTax = round2(g.previstasTax + (Number(r.taxAmount) || 0));
      g.previstasNet = round2(g.previstasNet + (Number(r.netAmount) || 0));
    }
    if (r.installmentStatus === 'recebida') {
      g.recebidas = round2(g.recebidas + r.amount);
      g.recebidasTax = round2(g.recebidasTax + (Number(r.taxAmount) || 0));
      g.recebidasNet = round2(g.recebidasNet + (Number(r.netAmount) || 0));
    }
    if (r.installmentStatus === 'paga') {
      g.pagas = round2(g.pagas + r.amount);
      g.pagasTax = round2(g.pagasTax + (Number(r.taxAmount) || 0));
      g.pagasNet = round2(g.pagasNet + (Number(r.netAmount) || 0));
    }
    bySeller.set(r.sellerId, g);
  }
  for (const g of bySeller.values()) {
    g.cardTotal = distinctCardTotal(g.rows);
    g.sales = new Set(g.rows.map((r) => r.saleId)).size;
  }
  const adm = f.administradoraId
    ? db.administradoras.find((a) => a.id === f.administradoraId) : null;
  const byInst = (st) => rows.filter((r) => r.installmentStatus === st);
  const checklist = borderoChecklist(f, rows, semValor);
  const { seal, staleSeal } = borderoSealFor(f, checklist);
  return {
    checklist, seal, staleSeal,
    filter: f,
    administradoraName: adm ? adm.name : 'Todas as administradoras',
    groups: [...bySeller.values()],
    rows,
    semValorCount: semValor.length,
    semValor: semValor.map((c) => ({
      id: c.id,
      clientName: c.clientName || 'Cliente',
      sellerName: (db.sellers.find((x) => x.id === c.sellerId) || {}).name || '—',
      code: c.code,
    })),
    totals: {
      count: rows.length,
      sales: new Set(rows.map((r) => r.saleId)).size,
      cardTotal: distinctCardTotal(rows),
      amount: sumRows(rows, 'amount'),
      grossAmount: sumRows(rows, 'grossAmount'),
      taxAmount: sumRows(rows, 'taxAmount'),
      netAmount: sumRows(rows, 'netAmount'),
      sellerAmount: sumRows(rows, 'sellerAmount'),
      previstas: sumRows(byInst('prevista'), 'amount'),
      previstasTax: sumRows(byInst('prevista'), 'taxAmount'),
      previstasNet: sumRows(byInst('prevista'), 'netAmount'),
      previstasCount: byInst('prevista').length,
      recebidas: sumRows(byInst('recebida'), 'amount'),
      recebidasTax: sumRows(byInst('recebida'), 'taxAmount'),
      recebidasNet: sumRows(byInst('recebida'), 'netAmount'),
      recebidasCount: byInst('recebida').length,
      pagas: sumRows(byInst('paga'), 'amount'),
      pagasTax: sumRows(byInst('paga'), 'taxAmount'),
      pagasNet: sumRows(byInst('paga'), 'netAmount'),
      pagasCount: byInst('paga').length,
      aguardandoAssembleiaCount: rows.filter((r) => !r.assemblyConfirmed).length,
      aguardandoAssembleiaNet: sumRows(
        rows.filter((r) => !r.assemblyConfirmed), 'netAmount'),
      prontosCount: rows.filter((r) => r.assemblyConfirmed).length,
      prontosNet: sumRows(rows.filter((r) => r.assemblyConfirmed), 'netAmount'),
    },
  };
});


/** Selar a conferência do borderô: só gestor, com data. Bloqueio
 *  sem motivo de liberação editável = 409 e nada é selado. */
route('POST', '/api/bordero/checklist/confirm', (req, res, body) => {
  const user = requireUser(req);
  requireGestorBordero(user);
  const query = new URLSearchParams({
    period: str(body.period), week: str(body.week), month: str(body.month),
    sellerId: str(body.sellerId), teamId: str(body.teamId),
    administradoraId: str(body.administradoraId), code: str(body.code),
    status: str(body.status),
  });
  const f = borderoFilter(query);
  const rows = borderoRows(f).filter((r) => r.amount !== null && r.amount !== undefined);
  const semValor = borderoSemValor(f);
  const checklist = borderoChecklist(f, rows, semValor);
  const overrideReason = capStr(body.overrideReason, 2000,
    'Motivo da liberação do borderô');
  if (checklist.blockers.length && !overrideReason) {
    throw new HttpError(409,
      'Borderô bloqueado pelo checklist: '
      + checklist.blockers.map((b) => b.label).join('; ')
      + '. Corrija ou informe o motivo da liberação para selar assim mesmo.');
  }
  if (!rows.length && !overrideReason) {
    throw new HttpError(409,
      'Borderô sem parcelas: nada para conferir/enviar neste filtro.');
  }
  if (!Array.isArray(db.borderoChecks)) db.borderoChecks = [];
  const seal = {
    id: uid(),
    filter: f,
    filterSignature: borderoFilterSignature(f),
    fingerprint: checklist.fingerprint,
    checkedBy: user.id,
    checkedByName: user.name,
    checkedAt: nowIso(),
    overrideReason: overrideReason || '',
    blockers: checklist.blockers.map((b) => b.key),
    warnings: checklist.warnings.map((b) => b.key),
    totals: {
      count: rows.length,
      sales: new Set(rows.map((r) => r.saleId)).size,
      cardTotal: distinctCardTotal(rows),
      grossAmount: sumRows(rows, 'grossAmount'),
      taxAmount: sumRows(rows, 'taxAmount'),
      netAmount: sumRows(rows, 'netAmount'),
      semValorCount: semValor.length,
    },
  };
  db.borderoChecks.push(seal);
  if (db.borderoChecks.length > 200) {
    db.borderoChecks = db.borderoChecks.slice(-200);
  }
  saveDb();
  return { seal, checklist };
});

/** Apuração da premiação/salário: SEMPRE pelo mês calendário
 *  selecionado (f.month), mesmo quando a folha/borderô está em
 *  período semanal ou em todos os períodos. */
function sellerAwardForMonth(sellerId, awardMonth) {
  const settings = normalizeCommissionSettings(db.commissionSettings);
  return db.administradoras.map((adm) => {
    const cfg = settings[adm.id] || commissionConfigFor(adm.id);
    const award = cfg.award || normalizeAward(null, adm);
    const sold = round2(db.sales
      .filter((sale) => sale.sellerId === sellerId
        && sale.administradoraId === adm.id
        && sale.status === 'aprovada' && !sale.isTest
        && String(sale.date || '').slice(0, 7) === awardMonth)
      .reduce((t, sale) => t + (Number(sale.value) || 0), 0));
    const hitGoal = award.minSold !== null && sold >= award.minSold;
    /* Batendo a meta, o TOTAL a ganhar é o percentual sobre o
       vendido no mês (Promove: 0,6% — 350 mil = R$ 2.100, e
       quanto mais vender acima, mais ganha, sem teto de faixa).
       Dentro do total já está o salário mínimo; a premiação é só
       a diferença acima dele. Nunca somar total + salário. */
    const awardPercent = award.awardPercent;
    const awardTotalAmount = hitGoal && awardPercent !== null
      ? round2(sold * awardPercent / 100) : null;
    const salaryAmount = award.minimumWage;
    let salaryComponent = null;
    let bonusAmount = null;
    let remunerationAmount = null;
    let remunerationKind = 'sem_regra';
    if (hitGoal && awardTotalAmount !== null) {
      bonusAmount = round2(Math.max(0, awardTotalAmount - (salaryAmount || 0)));
      remunerationKind = (salaryAmount || 0) > 0 && bonusAmount > 0
        ? 'salario_mais_premiacao' : 'premiacao';
      /* Salário mínimo garantido: se um dia ele passar do total
         pelo percentual, a premiação zera e o total não cai
         abaixo dele. */
      remunerationAmount = round2(Math.max(awardTotalAmount, salaryAmount || 0));
      salaryComponent = round2(remunerationAmount - bonusAmount);
    } else if (!hitGoal && salaryAmount !== null) {
      remunerationKind = 'salario_minimo';
      salaryComponent = salaryAmount;
      bonusAmount = 0;
      remunerationAmount = salaryAmount;
    } else if (hitGoal) {
      remunerationKind = 'premiacao_sem_percentual';
    }
    const awardAmount = bonusAmount;
    return {
      administradoraId: adm.id, administradoraName: adm.name,
      periodicity: cfg.periodicity, awardMonth, awardPeriodType: 'mes', sold,
      minSold: award.minSold, hitGoal,
      missingToGoal: award.minSold === null ? null
        : round2(Math.max(0, award.minSold - sold)),
      awardPercent, awardTotalAmount, awardAmount, bonusAmount, salaryComponent,
      minimumWage: salaryAmount,
      linearBonusPercent: award.linearBonusPercent, remunerationKind, remunerationAmount,
    };
  }).filter((row) => row.sold > 0 || row.minSold !== null || row.minimumWage !== null);
}
/** Remuneração mensal de um vendedor: premiação/salário por
 *  administradora + gratificação linear, tudo pelo mês calendário. */
function sellerMonthlyRemuneration(sellerId, awardMonth) {
  const awards = sellerAwardForMonth(sellerId, awardMonth);
  const promoveRow = awards.find((row) => isAwardPrimaryAdm(
    db.administradoras.find((a) => a.id === row.administradoraId)));
  const linearSold = round2(db.sales
    .filter((sale) => sale.sellerId === sellerId && sale.status === 'aprovada'
      && !sale.isTest && String(sale.date || '').slice(0, 7) === awardMonth
      && db.administradoras.some((a) => a.id === sale.administradoraId && a.linear === true))
    .reduce((t, sale) => t + (Number(sale.value) || 0), 0));
  const linearEligible = !!(promoveRow && promoveRow.hitGoal);
  const linearPercent = promoveRow ? promoveRow.linearBonusPercent : null;
  const linearBonus = {
    awardMonth, awardPeriodType: 'mes',
    sold: linearSold, percent: linearPercent, eligible: linearEligible,
    amount: linearEligible && linearPercent !== null
      ? round2(linearSold * linearPercent / 100) : 0,
  };
  const awardTotal = round2(awards.reduce(
    (t, row) => t + (Number(row.remunerationAmount) || 0), 0));
  return {
    awardMonth, awardPeriodType: 'mes', awards, promoveRow, linearBonus,
    awardTotal, total: round2(awardTotal + linearBonus.amount),
  };
}

/** Caixa de comissão do mês de fechamento: líquido efetivamente
 *  recebido (recebida/paga com data de recebimento no mês) e
 *  líquido previsto (parcelas previstas com vencimento no mês),
 *  já sem o imposto do CNPJ. Serve p/ conferir se o caixa cobre
 *  a folha do dia 1º — NÃO altera premiação/salário do vendedor. */
function commissionCashForMonth(month) {
  const received = [];
  const previstas = [];
  for (const c of db.commissions || []) {
    if (c.status === 'cancelada') continue;
    withSellerShare(c);
    for (const inst of c.installments || []) {
      if (inst.status === 'cancelada'
        || inst.amount === null || inst.amount === undefined) continue;
      const row = {
        amount: inst.amount,
        taxAmount: inst.taxAmount !== undefined && inst.taxAmount !== null
          ? inst.taxAmount : taxForAmount(inst.amount, c.taxPercent),
        netAmount: inst.netAmount !== undefined && inst.netAmount !== null
          ? inst.netAmount : netForAmount(inst.amount, c.taxPercent),
      };
      if ((inst.status === 'recebida' || inst.status === 'paga')
        && str(inst.receivedAt).slice(0, 7) === month) received.push(row);
      if (inst.status === 'prevista'
        && str(inst.dueDate || inst.dueMonth).slice(0, 7) === month) previstas.push(row);
    }
  }
  const totalsOf = (rows) => ({
    count: rows.length,
    grossAmount: sumRows(rows, 'amount'),
    taxAmount: sumRows(rows, 'taxAmount'),
    netAmount: sumRows(rows, 'netAmount'),
  });
  return { month, received: totalsOf(received), previstas: totalsOf(previstas) };
}
/** Folha mensal do dia 1º: fecha o mês anterior (ou o mês escolhido),
 *  lista cada colaborador e soma o caixa necessário. Só do gestor.
 *  A baixa guarda fotografia dos valores pagos. */
function monthlyPayroll(month) {
  const dueDate = `${shiftMonth(month, 1)}-01`;
  const payments = (db.payrollPayments || []).filter((p) => p && p.month === month);
  const paymentBySeller = new Map(payments.map((p) => [p.sellerId, p]));
  const soldInMonth = new Set((db.sales || [])
    .filter((sale) => !sale.isTest && sale.status === 'aprovada'
      && String(sale.date || '').slice(0, 7) === month)
    .map((sale) => sale.sellerId));
  const sellerIds = new Set([
    ...(db.sellers || []).filter((seller) => {
      /* Desligado que vendeu no mês continua na folha (premiação é
         dele); quem entrou depois do mês não ganha salário retroativo. */
      const createdMonth = seller.createdAt
        ? String(seller.createdAt).slice(0, 7) : '';
      if (createdMonth && createdMonth > month
        && !soldInMonth.has(seller.id)
        && !paymentBySeller.has(seller.id)) return false;
      return seller.active !== false || soldInMonth.has(seller.id);
    }).map((seller) => seller.id),
    ...payments.map((p) => p.sellerId),
  ]);
  const rows = [...sellerIds].map((sellerId) => {
    const seller = db.sellers.find((x) => x.id === sellerId);
    const payment = paymentBySeller.get(sellerId) || null;
    const calc = sellerMonthlyRemuneration(sellerId, month);
    const currentTotal = calc.total;
    const total = payment ? round2(payment.amount) : currentTotal;
    return {
      sellerId,
      sellerName: seller ? seller.name : (payment && payment.sellerName) || 'Colaborador removido',
      active: seller ? seller.active !== false : false,
      awardMonth: month, dueDate,
      awards: calc.awards, promove: calc.promoveRow || null,
      linearBonus: calc.linearBonus,
      awardTotal: calc.awardTotal,
      currentTotal, total,
      changedAfterPayment: !!payment && round2(payment.amount) !== currentTotal,
      status: payment ? 'paga' : 'a_pagar',
      paidAt: payment ? payment.paidAt : null,
      paidBy: payment ? payment.paidBy : null,
      paymentId: payment ? payment.id : null,
    };
  }).sort((a, b) => a.sellerName.localeCompare(b.sellerName, 'pt-BR'));
  const totalGeral = round2(rows.reduce((t, r) => t + r.total, 0));
  const totalPago = round2(rows.filter((r) => r.status === 'paga')
    .reduce((t, r) => t + r.total, 0));
  const totalAPagar = round2(totalGeral - totalPago);
  const cash = commissionCashForMonth(month);
  const netReceived = cash.received.netAmount;
  return {
    month, awardMonth: month, awardPeriodType: 'mes', dueDate,
    rows,
    /* Líquido recebido no mês (sem imposto do CNPJ) x caixa da
       folha: saldo/falta são referência de caixa do gestor; o
       valor a pagar ao colaborador não muda por causa do imposto. */
    commissionCash: {
      ...cash,
      caixaNecessario: totalAPagar,
      totalFolha: totalGeral,
      saldoAposFolha: round2(netReceived - totalGeral),
      saldoCaixaRestante: round2(netReceived - totalAPagar),
      faltaParaFolha: round2(Math.max(0, totalGeral - netReceived)),
      faltaCaixaNecessario: round2(Math.max(0, totalAPagar - netReceived)),
    },
    totals: {
      count: rows.length,
      paidCount: rows.filter((r) => r.status === 'paga').length,
      unpaidCount: rows.filter((r) => r.status !== 'paga').length,
      totalGeral, totalPago, totalAPagar,
      caixaNecessario: totalAPagar,
      commissionGrossReceived: cash.received.grossAmount,
      commissionTaxReceived: cash.received.taxAmount,
      commissionNetReceived: netReceived,
      commissionGrossPrevisto: cash.previstas.grossAmount,
      commissionTaxPrevisto: cash.previstas.taxAmount,
      commissionNetPrevisto: cash.previstas.netAmount,
      saldoAposFolha: round2(netReceived - totalGeral),
      faltaParaFolha: round2(Math.max(0, totalGeral - netReceived)),
    },
  };
}
route('GET', '/api/bordero/folha-mensal', (req, res, body, params, query) => {
  const user = requireUser(req);
  requireGestorBordero(user);
  const monthRaw = str(query.get('month')).slice(0, 7);
  const month = isMonthStr(monthRaw) ? monthRaw : shiftMonth(todaySP().slice(0, 7), -1);
  return monthlyPayroll(month);
});
route('POST', '/api/bordero/folha-mensal/pagar', (req, res, body) => {
  const user = requireUser(req);
  requireGestorBordero(user);
  const month = str(body.month).slice(0, 7);
  if (!isMonthStr(month)) throw bad('Informe o mês de fechamento da folha mensal.');
  if (month > todaySP().slice(0, 7)) {
    throw bad('Não dá para pagar folha de mês futuro. Feche o mês quando ele acontecer.');
  }
  const paidAt = str(body.date) || todaySP();
  if (!isDateStr(paidAt)) throw bad('Informe uma data de pagamento válida.');
  if (paidAt > todaySP()) throw bad('A data do pagamento não pode ser futura.');
  const sellerId = str(body.sellerId);
  const payroll = monthlyPayroll(month);
  const targets = payroll.rows.filter((row) => row.status !== 'paga'
    && (!sellerId || row.sellerId === sellerId));
  if (sellerId && !payroll.rows.some((row) => row.sellerId === sellerId)) {
    throw bad('Selecione um colaborador válido para a folha mensal.');
  }
  if (!targets.length) {
    throw new HttpError(409, sellerId
      ? 'A folha mensal deste colaborador já está paga.'
      : 'A folha mensal já está toda paga.');
  }
  if (!Array.isArray(db.payrollPayments)) db.payrollPayments = [];
  const created = targets.map((row) => {
    const payment = {
      id: uid(), month, dueDate: payroll.dueDate,
      sellerId: row.sellerId, sellerName: row.sellerName,
      amount: row.currentTotal,
      awardTotal: row.awardTotal,
      linearBonusAmount: row.linearBonus.amount,
      awards: row.awards, linearBonus: row.linearBonus,
      paidAt, paidBy: user.id, createdAt: nowIso(),
    };
    db.payrollPayments.push(payment);
    return payment;
  });
  saveDb();
  return {
    month, dueDate: payroll.dueDate, paidAt,
    paid: created.length,
    total: round2(created.reduce((t, p) => t + p.amount, 0)),
    payroll: monthlyPayroll(month),
  };
});
route('POST', '/api/bordero/folha-mensal/desfazer', (req, res, body) => {
  const user = requireUser(req);
  requireGestorBordero(user);
  const month = str(body.month).slice(0, 7);
  const sellerId = str(body.sellerId);
  if (!isMonthStr(month) || !sellerId) {
    throw bad('Informe o mês e o colaborador para desfazer a baixa.');
  }
  const before = (db.payrollPayments || []).length;
  db.payrollPayments = (db.payrollPayments || []).filter(
    (p) => !(p.month === month && p.sellerId === sellerId));
  if (db.payrollPayments.length === before) {
    throw new HttpError(409, 'Não há baixa desta folha mensal para desfazer.');
  }
  saveDb();
  return { month, sellerId, payroll: monthlyPayroll(month) };
});

/** Folha/recibo de um vendedor no período, por parcela:
 *  a pagar = recebidas; pagas pelo mês do pagamento; a receber =
 *  previstas. Repasse já refletido no valor do vendedor. */
route('GET', '/api/bordero/folha', (req, res, body, params, query) => {
  const user = requireUser(req);
  requireGestorBordero(user);
  const sellerId = str(query.get('sellerId'));
  const seller = sellerId ? db.sellers.find((x) => x.id === sellerId) : null;
  if (!seller) throw bad('Selecione o vendedor da folha de pagamento.');
  const f = borderoFilter(query);
  const all = borderoRows(
    { ...f, sellerId, teamId: '', administradoraId: '', code: '', status: '' },
    { paidByPaidMonth: true });
  const aPagar = all.filter((r) => r.installmentStatus === 'recebida'
    && r.sellerAmount !== null && r.sellerAmount !== undefined);
  const pagas = all.filter((r) => r.installmentStatus === 'paga');
  const aReceber = all.filter((r) => r.installmentStatus === 'prevista');
  const semValor = borderoSemValor({ ...f, sellerId, teamId: '', administradoraId: '', code: '', status: '' });
  /* Parcelas seguem o período da folha (semana na Promove); a meta
     de premiação/salário/gratificação é do mês calendário. */
  const awardMonth = f.month;
  const monthly = sellerMonthlyRemuneration(sellerId, awardMonth);
  const awards = monthly.awards;
  const linearBonus = monthly.linearBonus;
  const remuneration = monthly.total;
  return {
    filter: f,
    awardMonth, awardPeriodType: 'mes',
    awards,
    linearBonus,
    seller: {
      id: seller.id, name: seller.name,
      commissionSharePercent: seller.commissionSharePercent ?? null,
      sharePercent: sellerSharePercent(seller.id),
    },
    aPagar, pagas, aReceber,
    semValorCount: semValor.length,
    totals: {
      aPagarCount: aPagar.length,
      aPagar: sumRows(aPagar, 'sellerAmount'),
      aPagarGross: sumRows(aPagar, 'grossAmount'),
      aPagarTax: sumRows(aPagar, 'taxAmount'),
      aPagarNet: sumRows(aPagar, 'netAmount'),
      aPagarCardTotal: distinctCardTotal(aPagar),
      pagas: sumRows(pagas, 'sellerAmount'),
      pagasGross: sumRows(pagas, 'grossAmount'),
      pagasTax: sumRows(pagas, 'taxAmount'),
      pagasNet: sumRows(pagas, 'netAmount'),
      aReceber: sumRows(aReceber, 'sellerAmount'),
      aReceberGross: sumRows(aReceber, 'grossAmount'),
      aReceberTax: sumRows(aReceber, 'taxAmount'),
      aReceberNet: sumRows(aReceber, 'netAmount'),
      remuneration: round2(remuneration),
      award: round2(awards.reduce((t, row) => t + (Number(row.awardAmount) || 0), 0)),
      linearBonus: linearBonus.amount,
    },
  };
});

/** Repasse por vendedor: só o gestor edita; recalcula parcelas não
 *  pagas (previstas e recebidas), sem mexer em ajuste manual. */
route('PUT', '/api/commission-share', (req, res, body) => {
  const user = requireUser(req);
  requireGestorBordero(user);
  const seller = findOr404(db.sellers, str(body.sellerId), 'Vendedor');
  const value = numField(body.percent, 'Percentual de repasse', { max: 100 });
  seller.commissionSharePercent = value === null ? null
    : Math.round(value * 10000) / 10000;
  let recalculated = 0;
  for (const c of db.commissions || []) {
    if (c.sellerId !== seller.id || c.status === 'paga' || c.status === 'cancelada') continue;
    if (c.manualSellerAmount && c.manualSellerAmountValue !== undefined) continue;
    withSellerShare(c);
    const before = c.sellerAmount;
    c.sellerPercent = sellerSharePercent(seller.id);
    for (const inst of c.installments || []) {
      if (inst.status === 'prevista' || inst.status === 'recebida') {
        inst.sellerAmount = sellerAmountFor(inst.amount, seller.id);
      }
    }
    if ((c.installments || []).length) syncCommissionFromInstallments(c);
    else c.sellerAmount = sellerAmountFor(c.amount, seller.id);
    if (before !== c.sellerAmount) { recalculated += 1; c.updatedAt = nowIso(); }
  }
  saveDb();
  return {
    sellerId: seller.id,
    commissionSharePercent: seller.commissionSharePercent,
    sharePercent: sellerSharePercent(seller.id),
    recalculated,
  };
});

/** Ajuste manual do gestor numa venda, com motivo obrigatório.
 *  Não paga: aplica na hora distribuindo nas parcelas não pagas.
 *  Paga: fica congelada e o ajuste vira lançamento de diferença. */
route('POST', '/api/commissions/:id/adjust', (req, res, body, params) => {
  const user = requireUser(req);
  requireGestorBordero(user);
  const commission = findOr404(db.commissions || [], params.id, 'Comissão');
  if (commission.status === 'cancelada') {
    throw new HttpError(409, 'Comissão cancelada não pode ser ajustada.');
  }
  const reason = capStr(body.reason, 2000, 'Motivo do ajuste');
  if (!reason) throw bad('Informe o motivo do ajuste da comissão.');
  const amount = numField(body.amount, 'Valor da comissão');
  if (amount === null) throw bad('Informe o novo valor da comissão.');
  const sellerAmountIn = numField(body.sellerAmount, 'Valor do vendedor');
  withSellerShare(commission);
  const newAmount = round2(amount);
  const newSellerAmount = sellerAmountIn === null
    ? sellerAmountFor(newAmount, commission.sellerId) : round2(sellerAmountIn);
  const entry = {
    at: nowIso(), by: user.id, reason,
    fromAmount: commission.amount, toAmount: newAmount,
    fromTaxAmount: commission.taxAmount,
    toTaxAmount: taxForAmount(newAmount, commission.taxPercent),
    fromNetAmount: commission.netAmount,
    toNetAmount: netForAmount(newAmount, commission.taxPercent),
    fromSellerAmount: commission.sellerAmount, toSellerAmount: newSellerAmount,
    status: commission.status,
  };
  if (!Array.isArray(commission.adjustments)) commission.adjustments = [];
  if (commission.status === 'paga') {
    const diffAmount = round2(newAmount - (Number(commission.amount) || 0));
    const diffSeller = round2(newSellerAmount - (Number(commission.sellerAmount) || 0));
    if (diffAmount === 0 && diffSeller === 0) {
      throw bad('O ajuste não gera diferença: os valores são os mesmos da comissão já paga.');
    }
    const diff = {
      ...commission,
      id: uid(),
      amount: diffAmount, grossAmount: diffAmount,
      taxAmount: taxForAmount(diffAmount, commission.taxPercent),
      netAmount: netForAmount(diffAmount, commission.taxPercent),
      sellerAmount: diffSeller,
      status: 'a_receber',
      month: todaySP().slice(0, 7),
      createdAt: nowIso(), updatedAt: nowIso(),
      receivedAt: null, receivedBy: null, paidAt: null, paidBy: null,
      cancelledAt: null, cancelReason: '',
      isAdjustment: true, adjustmentOf: commission.id,
      adjustmentReason: reason,
      manualAmount: true, manualAmountValue: diffAmount,
      manualSellerAmount: true, manualSellerAmountValue: diffSeller,
      adjustments: [entry],
      installments: [{
        n: 1, percent: null, amount: diffAmount, grossAmount: diffAmount,
        taxPercent: commission.taxPercent,
        taxAmount: taxForAmount(diffAmount, commission.taxPercent),
        netAmount: netForAmount(diffAmount, commission.taxPercent),
        sellerAmount: diffSeller,
        dueDate: todaySP(), dueMonth: todaySP().slice(0, 7), status: 'prevista',
        receivedAt: null, receivedBy: null, paidAt: null, paidBy: null,
        anticipated: false, originalDueDate: null, originalDueMonth: null, anticipationReason: '',
        anticipatedAt: null, anticipatedBy: null,
      }],
    };
    commission.adjustments.push({ ...entry, differenceId: diff.id });
    commission.updatedAt = nowIso();
    db.commissions.push(diff);
    saveDb();
    return { adjusted: commission, difference: diff };
  }
  commission.manualAmount = true;
  commission.manualAmountValue = newAmount;
  commission.manualSellerAmount = sellerAmountIn !== null;
  commission.manualSellerAmountValue = sellerAmountIn !== null ? newSellerAmount : undefined;
  commission.adjustmentReason = reason;
  commission.sellerPercent = sellerSharePercent(commission.sellerId);
  if ((commission.installments || []).length) {
    scaleInstallmentsToTotal(commission, newAmount,
      sellerAmountIn !== null ? newSellerAmount : undefined);
  } else {
    commission.amount = newAmount;
    commission.sellerAmount = newSellerAmount;
    commission.installments = [{
      n: 1, percent: commission.percent ?? null, amount: newAmount,
      grossAmount: newAmount, taxPercent: commission.taxPercent,
      taxAmount: taxForAmount(newAmount, commission.taxPercent),
      netAmount: netForAmount(newAmount, commission.taxPercent),
      sellerAmount: newSellerAmount,
      dueDate: commissionDueDate(commission.saleDate || commission.month, 0, commission.periodicity),
      dueMonth: commissionDueDate(commission.saleDate || commission.month, 0, commission.periodicity).slice(0, 7),
      status: commission.status === 'recebida' ? 'recebida' : 'prevista',
      receivedAt: commission.receivedAt || null, receivedBy: commission.receivedBy || null,
      paidAt: null, paidBy: null, anticipated: false, originalDueMonth: null,
      anticipationReason: '', anticipatedAt: null, anticipatedBy: null,
    }];
    syncCommissionFromInstallments(commission);
  }
  commission.adjustments.push(entry);
  commission.updatedAt = nowIso();
  saveDb();
  return { adjusted: commission, difference: null };
});

/** Marcar parcelas recebidas da folha como pagas, com data. Só gestor.
 *  ids aceita "comissaoId:parcela" (folha) ou comissaoId (todas). */
route('POST', '/api/commissions/pay-all', (req, res, body) => {
  const user = requireUser(req);
  requireGestorBordero(user);
  const seller = findOr404(db.sellers, str(body.sellerId), 'Vendedor');
  const ids = [...new Set(Array.isArray(body.ids) ? body.ids.map((x) => str(x)).filter(Boolean) : [])];
  if (!ids.length) throw bad('Nenhuma comissão selecionada para pagar.');
  if (ids.length > 500) throw bad('Comissões demais de uma vez. Filtre um período menor.');
  const paidAt = commissionDate(body);
  const targets = [];
  for (const rawId of ids) {
    const sep = rawId.lastIndexOf(':');
    const commissionId = sep > 0 ? rawId.slice(0, sep) : rawId;
    const instN = sep > 0 ? Number(rawId.slice(sep + 1)) : null;
    const c = findOr404(db.commissions || [], commissionId, 'Comissão');
    if (c.sellerId !== seller.id) {
      throw new HttpError(409, 'A folha tem comissão de outro vendedor. Atualize a tela e tente de novo.');
    }
    withSellerShare(c);
    const insts = instN !== null && Number.isInteger(instN)
      ? (c.installments || []).filter((i) => i.n === instN)
      : (c.installments || []).filter((i) => i.status === 'recebida');
    if (!insts.length) {
      throw new HttpError(409,
        'Só comissão recebida da administradora pode ser paga ao vendedor. Atualize a folha e tente de novo.');
    }
    for (const inst of insts) {
      if (!targets.some((t) => t.commission === c && t.inst === inst)) {
        targets.push({ commission: c, inst });
      }
    }
  }
  for (const { inst } of targets) {
    if (inst.status !== 'recebida') {
      throw new HttpError(409,
        'Só comissão recebida da administradora pode ser paga ao vendedor. Atualize a folha e tente de novo.');
    }
    if (inst.sellerAmount === null || inst.sellerAmount === undefined) {
      throw new HttpError(409,
        'Há comissão sem valor na folha. Cadastre a grade do código antes de pagar.');
    }
    if (inst.receivedAt && paidAt < inst.receivedAt) {
      throw bad('A data do pagamento não pode ser anterior ao recebimento de uma das comissões.');
    }
  }
  let total = 0;
  const touched = new Set();
  for (const { commission: c, inst } of targets) {
    inst.status = 'paga';
    inst.paidAt = paidAt;
    inst.paidBy = user.id;
    total = round2(total + (Number(inst.sellerAmount) || 0));
    touched.add(c);
  }
  for (const c of touched) {
    syncCommissionFromInstallments(c);
    c.updatedAt = nowIso();
  }
  saveDb();
  return { paid: targets.length, total, paidAt, sellerId: seller.id };
});

// Backup (A6) ---------------------------------------------------------------
/** Backup baixável do banco (JSON + manifesto), só do gestor.
 *  Sessões NÃO vão no arquivo (ninguém restaura login junto).
 *  Senhas vão só como hash scrypt com sal, nunca em texto puro —
 *  mesmo assim o arquivo é SENSÍVEL: tem dados pessoais dos clientes
 *  e os hashes, então deve ser guardado em local seguro/criptografado.
 *  Documentos e áudios em si não estão neste JSON: o backup completo
 *  é copiar a pasta de dados inteira (db.json + uploads/ + audit.log). */
function serveBackup(req, res) {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor pode baixar o backup do CRM.');
  const database = structuredClone(db);
  database.sessions = [];
  const counts = {};
  for (const key of ['users', 'sellers', 'teams', 'leads', 'sales', 'surveys',
    'activities', 'administradoras', 'documents', 'commissions',
    'payrollPayments', 'borderoChecks', 'celebrations']) {
    counts[key] = Array.isArray(database[key]) ? database[key].length : 0;
  }
  const payload = {
    manifest: {
      app: 'crm-ss-capital-prime-oficial',
      kind: 'backup-banco-json',
      version: database.version || 1,
      exportedAt: nowIso(),
      exportedBy: { id: user.id, name: user.name, role: user.role },
      counts,
      warning: 'Arquivo sensível: contém dados pessoais dos clientes e os '
        + 'hashes de senha (scrypt com sal), nunca senhas em texto puro. '
        + 'Guarde em local seguro, de preferência criptografado e fora da '
        + 'hospedagem. Documentos e áudios não estão neste JSON: para o '
        + 'backup completo, copie a pasta de dados inteira '
        + '(db.json, uploads/ e audit.log).',
    },
    database,
  };
  audit('backup.exported', user, { counts: JSON.stringify(counts) });
  res.setHeader('Content-Disposition',
    `attachment; filename="crm-ss-capital-prime-backup-${todaySP()}.json"`);
  return sendJson(req, res, 200, payload);
}

// ------------------------------------------------------------- HTTP / static
const CSP = "default-src 'self'; img-src 'self' data:; media-src 'self'; style-src 'self' 'unsafe-inline'; "
  + "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
function securityHeaders(req) {
  const headers = {
    'Content-Security-Policy': CSP,
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY',
  };
  const proto = str(req && req.headers['x-forwarded-proto']).split(',')[0].trim().toLowerCase();
  if (proto === 'https') {
    headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
  }
  return headers;
}
const acceptsGzip = (req) => /\bgzip\b/.test(str(req && req.headers['accept-encoding']));

function sendJson(req, res, status, payload) {
  let body = Buffer.from(JSON.stringify(payload));
  const headers = {
    ...securityHeaders(req),
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    Vary: 'Accept-Encoding',
  };
  // JSON grande (state com fotos) vai gzipado quando o cliente aceita.
  if (body.length > 1024 && acceptsGzip(req)) {
    body = zlib.gzipSync(body, { level: 6 });
    headers['Content-Encoding'] = 'gzip';
  }
  headers['Content-Length'] = body.length;
  res.writeHead(status, headers);
  res.end(req && req.method === 'HEAD' ? undefined : body);
}

// Estáticos por WHITELIST, pré-carregados em memória no boot (com gzip
// pré-computado p/ texto). Qualquer outro caminho — data/db.json, server.js,
// package.json, *.json — é 404, inclusive na publicação achatada na raiz.
//
// Cache sem esconder atualização (o navegador do Flavio já ficou com app.js
// velho por 1 dia): o index.html é sempre `no-cache` (revalida a cada visita)
// e o servidor injeta nele a versão de cada asset como hash do conteúdo
// (app.js?v=<hash>). Asset pedido com a versão atual ganha cache longo
// `immutable`; sem versão ou com versão velha, `no-cache` (revalida pelo
// ETag). Como a versão é o hash, publicar arquivo novo muda a URL sozinho —
// ninguém precisa subir número de versão na mão nem dar Ctrl+Shift+R.
// Logo nova embutida em base64 (2026-12-14): a publicação achatada de
// teste só sobe arquivos de texto UTF-8, então o JPEG não pode depender
// de arquivo binário no repositório. A fonte continua sendo
// public/logo-ss-empreendimentos.jpg; se a logo mudar, regenere o bloco
// entre os marcadores a partir desse arquivo (ver README, "Publicar").
// BEGIN LOGO_SS_EMPREENDIMENTOS_JPG_BASE64
const LOGO_SS_EMPREENDIMENTOS_JPG_BASE64 = [
  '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',
  'vWmJrCYAAAAAAAABJe735fdq3m+b6WLa6cIuF7JztnZ3Pr6Pq81vY1P1fL5rq/sc1uNM0TAVda4O30cbwfWx7+lLeF1YeX5Pdy+ltfVz7RtPNGTR597WDz66',
  '3rvXfxNb7GLF6Tcqv5OG1/J59vS9Dz+qcWJ8/B7efGsdXPZsb5Wbe+NunSlMWqrTTci0Y1qUxfNEwAAAAAAAAABO54abtrXge3iU9ONV6Jys3DTO9Lm09T0+',
  'evo5vf52TqnrcvMud9kWI0zhKfRpfqnjeD7PjeJ6nD6u7b823bXyzep5lOLjpq+m76ah4XfnaqvnEk11mq5S9Vyl71/DXIu4bKImxY2ysWt8bdGucU2rTRet',
  'NNqxE1hKExBEJAAAAAAAAAAJNx9ryPU86cNbmVS+X6HPp6Hqct/S9GOfOyfX82q3rTF8fj6ee829zl82OjNdrb0NyrO6bZ5+voR52l65tn52kbW0fUu2MK50',
  'ZWotSUSqiZqrM1RauulrlzLS5NLyhbtaVot6Z0U3pTFq0xaIiYiJiExARMAAAAAAAAAAAE+7lpttjx/Vv5XPrm+jzaen6XO9HO6eDKuetxUYvNpgeZ5vo+D4',
  'PpU5t6fueXu24c19io8Ptm9zzd8zs59N0X089XtdtNn2Lm09T0OHqua3vjzrD9LkmETVEzMWqqpaq5W0zW0oUU2rTRetNNqxFoiJiExBERImIAAAAAAAAAAA',
  'AGRuHJ17Fe8P1PQ9Ll09L0css7M9Lzr1Pdz4OscPXpWn9zJ3bv5Nqz/I7cKvx+7JytcNc0/1ePR/K9THK3atvTy+XXzfP5uv0vR4t/X9Pmn09G9jy+a+F6/M',
  'TCYVTFpqrMzEzCYpmIia0xaITERMQRESEIkAAAAAAAAAAAAEjO3fi7Ny9n530/Q9CuGZT63n67ouumnej2U3DYsL0YHieldy+fS9rPZyappnu+fhZHRnuno8',
  'nRk67y9NOTjrk5+Ovpetyaetm4Z5N3bmuaR63LybwfW54TEzEzMSmJCEoiYhMRCETEJQCYgAAAAAAAAAAAAAkDJ3fk6ui3fJ6dI1H08PZ3XfH2sDyPQ86953',
  'bnXr465qXredqFj0+ZFqrhsfueZ6dijn0zMrDXO9Hm09L1OafQyb8t2rfC1j5a29K9HLlPl+5wxMxKJlEgIiJIQiSJhATEAAAAAAAAAAAAAAAJlN/cM77t7X',
  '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',
  'rlFb3E8q9S24/ryfbmi2tylWFJMqMkK8d0UsRCStLqSpkkPKjS0+qXUkTmki7k7shQco3RKDi7PkSFvsQ2IsqVNicnLr+ghV7Mvq6Ms11GMp1Jroy82KhKXV',
  'kKMKe45onXiN3d2UqercjJE4Rn1JYT/ix4eSNDWSIvwOoo/InUcnv+hREjNkYU5/JDwcH0Y8PCPc2j3OLYdZ9iVSUuuaZGvNCxNuwsUOun3G4vueg1JdEOpJ',
  '/pEIjI1kpjY/2SYmahvJ/s1k9iM4dyUl2L8z/SvkfJcuPmXtP2Fk/bSJMW4+V5rnfX2VmuZcyyft3tkti/vv6S5l+lXMvcWT9tZP2l7K5XyLnXKsn7ayfuPk',
  'XK83yLnWT5X7ayf0EMsJcr5FzPN5rJ+2vaWa5VlcvyvkXKuR8r9tZP3XmvYfIufbnftrJ+w+V5ofO+Re0+R5r6DyfK80PnfIvaeSyfuLJ+2uRD53yLkXKuV+',
  '/YsW9m/JfmuPkRfNcq5L8j9y7Lv/AKGlzPmWdjTt9uxbmS1IajHqOnfoMQldHpTsOn4HlT32JJRV8ouxoQ+uVONya0rKDvsWLR8lRadvr2EhIsNFuSkit1KO',
  '6sVo23yprYn8iluiqrPKl1Ky9OSEVFZ5QK2VPqVNo5N3iuRIsNDX0EhRIwHTJRGuShuV/kYZepmJ8ZUFeJV+RhY3uYj5ZUPkYjaOcPkYiNt8odbGJypfIrr0',
  '8qQokYDpjiNexYUGxUZH48zhNdTSj0+RSh5FUpruflU10I4yD+RKrSfcbh5NvJpNJhkYn5GFha8mV5apZYX4FVNzZSXCp3ZOWp3yw/zRi/jm3pqIxEbwKavK',
  'xRd6rMX2yo/NGJi3HYhRm30LCiWQtPki4eTjUorqRr0pIlofRjgcJjpscGaWWfJc1M4khVZeTiMUxOPgioPsfj0pLoRwtOPUlCkuiHpXY1IdRmowm9yvKEZe',
  'pE8S3G0c8J8BVbVtLMZHbVnhv8iMZ8VniPkhLXTKSs3LwYT5mN7ZUPmjEtxhdFPEST3Likal4Fp7oVOm+x+LTkthYSEV6iVKlHsXiuiOLbofkSPyZjryOLIc',
  'n7SkRmOoOQ2PPB9zFfPkwnwKztVbGuJT/seWG+aMZ8c8T1X9GEleFitHhxl/Jg/mY3tlQ+aMX8ORCYpEaliVQchsfvply43y4TuYr/JyYT4Fb/IzCzvCxiYa',
  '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',
  'mlzMzMzMzMzMzMzMgiTKCfRiKHhPbe1MzMgfR7TMzMzMzMzMzMzMxkTMY6Qsqy3/AJ997MzMLFnJzMzMzMzMzMzMzMxxzMgtTnaEbO2SBkzIUpg37MzMzMzM',
  'zMzMzMylTMyLeA3tVYpQVeigHdRmXMzMzMzMzMzMzMzFzMzNAxR2hf1Ul0pm4g7Rm8zMzMzMzMzMzMzMzMzMimwYR8pliZUc85bhgczMzMzMzMzMzMzMzMzM',
  'yOZHlMB838WIEF7avczMzMzMzMzMzMzMzMTAHIy8NYIye3ZcmMiHpMzMjMzMAMzMzMzMj7Lv9LzhUJpMoPzVs9DHBcW8z0yPyTTMzMzMzPQH0SPFuHg7fk/8',
  'Y8inYbKkyXPMiF9MzMzMxUFjynN8hOsvcFnKvthU8bYCdDKMzNLMzMzMj57iacxwzDLdyLhhoCfefs4izk+nTMDkzMzMyfGRb8zIPMD5hwEt4cVABEyFPDzP',
  'p8wxDMzMzMyzd8zMxMidtw28KZEp3MzK98yGTHzIsMzMzMzLzMzMzMzRRM/sixt8HAzMeGzLec3MfDzMzMzMwcfMzMzDWjzRHnoIvODMxI/MvvZMw7PMzMzM',
  'zLc8zMzMB0d8zPsQTM1MzIz8wUSsTPO8zMzMzM4MzMzEg7dOjMO0TMzQzMxPzKIvY8u5zIzMzMzDxMzMDEAP98yMTMyHhMwMfMyAfbyxHMLMzMzIeLzBJnTM',
  'ieSDzMzIMMzHH888yxeWs8gUzMzMzLmhLOEszLbxi8zMztTM/D1kzFByJEe3TMzMzJ6GOny5zIfgF2PMx61MiydtPBJ/twvNjMzMzMWmKtUOh0iEzFwMzAQE',
  'zIhAGFiYf5ZeUMzMzMHoTQV3TwtJCOFEjkAMTK4HNjxwl6wLYczMzMnpwTM8XBop0cfISBt6rYVgnJF5OYPHH2TMzMzVxzGzu42EEfhao8Gs6Q08xZ5gT5Vc',
  '9BVczMyKPG4Izp03cX2IeAwWzUUYLKYVRWU+IVDqTMrlhitTQLrevcM4YzjCjJooh8WNCq/ZPcSdGRxSD3b9HS8fU2HDmZtMAc3n0OzqhEllNZgqLo88yeCj',
  'Wsm4OwWPSNSMx+yF5c3AZiSqqFhUImTMzMe7iCOwRDBmXMxEXMFNcCDcYp0IjbD7PdnMzMzYf0v4NcixhM00OrY7xtwsCxdqTXbzvRrMzMzIVD93ZSZUaMy+',
  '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',
].join('');
// END LOGO_SS_EMPREENDIMENTOS_JPG_BASE64
const EMBEDDED_STATIC_FILES = {
  'logo-ss-empreendimentos.jpg': Buffer.from(LOGO_SS_EMPREENDIMENTOS_JPG_BASE64, 'base64'),
};
const STATIC_FILES = {
  '/': { file: 'index.html', type: 'text/html; charset=utf-8', gzip: true },
  '/index.html': { file: 'index.html', type: 'text/html; charset=utf-8', gzip: true },
  '/app.js': { file: 'app.js', type: 'text/javascript; charset=utf-8', gzip: true },
  '/styles.css': { file: 'styles.css', type: 'text/css; charset=utf-8', gzip: true },
  '/banner-predio.jpg': { file: 'banner-predio.jpg', type: 'image/jpeg', gzip: false },
  // Logo nova do Flavio (2026-12-14): SS + CAPITAL PRIME
  // EMPREENDIMENTOS sobre fundo preto.
  '/logo-ss-empreendimentos.jpg': { file: 'logo-ss-empreendimentos.jpg', type: 'image/jpeg', gzip: false },
  // Som real da comemoração (aplausos + fogos, fontes livres — ver README).
  // MP3 já é comprimido: sem gzip, mas com ETag e versão por hash igual ao resto.
  '/celebration-sale.mp3': { file: 'celebration-sale.mp3', type: 'audio/mpeg', gzip: false },
  '/celebration-goal.mp3': { file: 'celebration-goal.mp3', type: 'audio/mpeg', gzip: false },
  // Som real da Corrida da Meta (motor de corrida, CC0 — ver README).
  '/race-launch.mp3': { file: 'race-launch.mp3', type: 'audio/mpeg', gzip: false },
  '/race-start.mp3': { file: 'race-start.mp3', type: 'audio/mpeg', gzip: false },
  '/race-pass.mp3': { file: 'race-pass.mp3', type: 'audio/mpeg', gzip: false },
};
const staticAssets = new Map();
function loadStaticAssets() {
  const rawByFile = new Map();
  for (const spec of Object.values(STATIC_FILES)) {
    if (rawByFile.has(spec.file)) continue;
    let content = EMBEDDED_STATIC_FILES[spec.file] || null;
    if (!content) {
      try { content = fs.readFileSync(path.join(PUBLIC_DIR, spec.file)); } catch { content = null; }
    }
    rawByFile.set(spec.file, content);
  }
  const versions = {};
  for (const [file, content] of rawByFile) {
    if (content && file !== 'index.html') {
      versions[file] = crypto.createHash('sha256').update(content).digest('hex').slice(0, 12);
    }
  }
  const byFile = new Map();
  for (const spec of Object.values(STATIC_FILES)) {
    if (byFile.has(spec.file)) continue;
    let content = rawByFile.get(spec.file);
    if (content && spec.file === 'index.html') {
      // Referências do index ganham ?v=<hash do asset> (substitui versão
      // antiga se houver uma escrita no HTML).
      content = Buffer.from(content.toString('utf8').replace(
        /((?:href|src)=")(app\.js|styles\.css|banner-predio\.jpg|logo-ss-empreendimentos\.jpg|celebration-sale\.mp3|celebration-goal\.mp3|race-launch\.mp3|race-start\.mp3|race-pass\.mp3)(?:\?v=[^"]*)?(")/g,
        (match, pre, file, post) => (versions[file] ? `${pre}${file}?v=${versions[file]}${post}` : match),
      ), 'utf8');
    }
    byFile.set(spec.file, content && {
      content,
      gzipped: spec.gzip ? zlib.gzipSync(content, { level: 9 }) : null,
      etag: `"${crypto.createHash('sha256').update(content).digest('hex').slice(0, 32)}"`,
      version: versions[spec.file] || null,
    });
  }
  for (const [routePath, spec] of Object.entries(STATIC_FILES)) {
    const asset = byFile.get(spec.file);
    if (asset) staticAssets.set(routePath, { ...spec, ...asset });
  }
}
function serveStatic(req, res, pathname, searchParams) {
  const asset = staticAssets.get(pathname);
  if (!asset) return sendJson(req, res, 404, { error: 'Página não encontrada.' });
  const requestedVersion = searchParams ? searchParams.get('v') : null;
  const cache = asset.file !== 'index.html' && requestedVersion && requestedVersion === asset.version
    ? 'public, max-age=31536000, immutable'
    : 'no-cache';
  const headers = {
    ...securityHeaders(req),
    'Content-Type': asset.type,
    'Cache-Control': cache,
    ETag: asset.etag,
    Vary: 'Accept-Encoding',
  };
  const ifNoneMatch = str(req.headers['if-none-match']);
  if (ifNoneMatch && ifNoneMatch.split(',').map((t) => t.trim().replace(/^W\//, ''))
    .some((t) => t === '*' || t === asset.etag)) {
    res.writeHead(304, headers);
    return res.end();
  }
  let body = asset.content;
  if (asset.gzipped && acceptsGzip(req)) {
    body = asset.gzipped; // nunca gzipa o jpg (já comprimido)
    headers['Content-Encoding'] = 'gzip';
  }
  headers['Content-Length'] = body.length;
  res.writeHead(200, headers);
  return res.end(req.method === 'HEAD' ? undefined : body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let tooLarge = false;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        // Drena o resto sem guardar (413 limpo, sem resetar a conexão).
        tooLarge = true;
        chunks.length = 0;
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (tooLarge) return reject(new HttpError(413, 'As informações enviadas são muito grandes. Reduza o tamanho e tente de novo.'));
      const text = Buffer.concat(chunks).toString('utf8');
      if (!text.trim()) return resolve({});
      try {
        const parsed = JSON.parse(text);
        resolve(parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {});
      } catch {
        reject(bad('Não consegui ler as informações enviadas. Atualize a página e tente de novo.'));
      }
    });
    req.on('error', reject);
  });
}

/** Corpo binário com teto (upload de documento/áudio), drenando o excesso. */
function readRawBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let tooLarge = false;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) { tooLarge = true; chunks.length = 0; return; }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (tooLarge) {
        return reject(new HttpError(413,
          'Arquivo muito grande. Documento: até 8 MB. Áudio de pré-checagem: até 16 MB.'));
      }
      return resolve(Buffer.concat(chunks));
    });
    req.on('error', reject);
  });
}

/* SSE da comemoração ao vivo: só com login; replay só do que passou do
 * cursor (since/Last-Event-ID); sem cursor válido, nada de festa antiga. */
function serveLiveEvents(req, res, searchParams) {
  const user = currentUser(req);
  if (!user) return sendJson(req, res, 401, { error: 'Sessão expirada. Faça login novamente.' });
  const tab = str(searchParams.get('tab')).slice(0, 80);
  const rawSince = req.headers['last-event-id'] !== undefined
    ? req.headers['last-event-id'] : searchParams.get('since');
  const since = Number(rawSince);
  const cursor = Number.isInteger(since) && since >= 0 ? since : (db.celebrationSeq || 0);
  res.writeHead(200, {
    ...securityHeaders(req),
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-store',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no',
  });
  res.write('retry: 3000\n\n');
  res.write(`event: hello\ndata: ${JSON.stringify({ seq: db.celebrationSeq || 0 })}\n\n`);
  for (const event of db.celebrations || []) {
    if (event.id > cursor && !(tab && event.originTab === tab)) {
      res.write(`id: ${event.id}\nevent: celebration\ndata: ${JSON.stringify(publicCelebration(event))}\n\n`);
    }
  }
  const client = { res, userId: user.id, tab, tokenHash: tokenHash(sessionToken(req) || '') };
  liveClients.add(client);
  /* Teto por usuário: aba esquecida não acumula conexão no gratuito. */
  const mine = [...liveClients].filter((c) => c.userId === user.id);
  while (mine.length > 12) {
    const oldest = mine.shift();
    try { oldest.res.end(); } catch { /* já fechou */ }
    liveClients.delete(oldest);
  }
  const heartbeat = setInterval(() => {
    if (!currentUser(req) || res.destroyed || res.writableEnded) {
      clearInterval(heartbeat);
      liveClients.delete(client);
      try { res.end(); } catch { /* já fechou */ }
      return;
    }
    try { res.write(': ping\n\n'); } catch { /* fecha no close */ }
  }, 25000);
  if (heartbeat.unref) heartbeat.unref();
  req.on('close', () => { clearInterval(heartbeat); liveClients.delete(client); });
  return undefined;
}

async function handle(req, res) {
  let pathname;
  let url;
  try {
    url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    pathname = decodeURIComponent(url.pathname);
  } catch {
    return sendJson(req, res, 400, { error: 'Não consegui abrir este endereço. Confira o link e tente de novo.' });
  }
  const isApi = pathname.startsWith('/api/') || pathname === '/health';
  if (!isApi) {
    if (req.method === 'GET' || req.method === 'HEAD') return serveStatic(req, res, pathname, url.searchParams);
    return sendJson(req, res, 404, { error: 'Esta página não foi encontrada.' });
  }
  if (dbBlocked) {
    // Banco corrompido/bloqueado: setup e login fechados até recuperação manual.
    if (pathname === '/health') {
      return sendJson(req, res, 503, {
        ok: false, app: 'crm-ss-capital-prime-oficial', maintenance: true, error: DB_BLOCKED_MSG,
      });
    }
    return sendJson(req, res, 503, { error: DB_BLOCKED_MSG, maintenance: true });
  }
  /* Upload binário e abertura de arquivo têm corpo/resposta próprios. */
  const uploadMatch = req.method === 'POST'
    && pathname.match(/^\/api\/leads\/([^/]+)\/documents$/);
  if (uploadMatch) return handleDocumentUpload(req, res, uploadMatch[1]);
  const fileMatch = (req.method === 'GET' || req.method === 'HEAD')
    && pathname.match(/^\/api\/documents\/([^/]+)\/file$/);
  if (fileMatch) return serveDocumentFile(req, res, fileMatch[1]);
  if (req.method === 'GET' && pathname === '/api/backup') {
    return serveBackup(req, res);
  }
  if (req.method === 'GET' && pathname === '/api/events') {
    return serveLiveEvents(req, res, url.searchParams);
  }
  const matched = routes.find((r) => r.method === req.method && r.regex.test(pathname));
  if (!matched) return sendJson(req, res, 404, { error: 'Esta página não foi encontrada.' });
  const params = {};
  matched.keys.forEach((key, i) => { params[key] = matched.regex.exec(pathname)[i + 1]; });
  const body = ['POST', 'PUT', 'PATCH'].includes(req.method) ? await readBody(req) : {};
  // Em caso de erro, desfaz qualquer mutação parcial em memória.
  const snapshot = req.method === 'GET' ? null : structuredClone(db);
  try {
    const result = matched.handler(req, res, body, params, url.searchParams);
    if (result && typeof result === 'object' && 'status' in result && 'body' in result) {
      return sendJson(req, res, result.status, result.body);
    }
    return sendJson(req, res, 200, result === undefined ? { ok: true } : result);
  } catch (err) {
    if (snapshot) db = snapshot;
    throw err;
  }
}

loadDb();
loadStaticAssets();
const server = http.createServer((req, res) => {
  handle(req, res).catch((err) => {
    if (res.headersSent || res.destroyed || res.writableEnded) return undefined;
    if (err instanceof HttpError) {
      const payload = { error: err.message };
      if (err.missing) payload.missing = err.missing;
      return sendJson(req, res, err.status, payload);
    }
    console.error('Erro interno:', err);
    return sendJson(req, res, 500, { error: 'Algo deu errado por aqui. Tente novamente em instantes.' });
  });
});
server.listen(PORT, HOST, () => {
  console.log(`CRM SS Capital Prime ouvindo em http://${HOST}:${server.address().port} (dados em ${DATA_DIR})`);
});
