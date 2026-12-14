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
    let content = null;
    try { content = fs.readFileSync(path.join(PUBLIC_DIR, spec.file)); } catch { content = null; }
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
