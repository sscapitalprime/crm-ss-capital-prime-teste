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
/* Tetos de sanidade (B5): variável de ambiente errada não pode
 * desligar o limite de corpo nem o de tentativas de login. */
const clampEnvInt = (raw, fallback, min, max) => {
  const n = Number(raw);
  return Number.isFinite(n) && n > 0 ? Math.min(max, Math.max(min, Math.floor(n))) : fallback;
};
const MAX_BODY_BYTES = clampEnvInt(process.env.CRM_MAX_BODY_BYTES, 10 * 1024 * 1024, 1024, 32 * 1024 * 1024);
const MAX_VALUE = 999999999; // teto são para crédito/metas/valores (R$)
const LOGIN_MAX_FAILURES = clampEnvInt(process.env.CRM_LOGIN_MAX_FAILURES, 10, 3, 100);
const LOGIN_WINDOW_MS = clampEnvInt(process.env.CRM_LOGIN_WINDOW_MS, 10 * 60 * 1000, 60 * 1000, 24 * 60 * 60 * 1000);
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
    publications: [], publicationPauses: [],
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
    { id: uid(), name: 'Vendedora Demo', email: 'demo1@exemplo.invalid', phone: '11999990001', teamId: team.id, goal: 1000000, photo: null, active: true, createdAt: nowIso(), publicationsStartDate: todaySP() },
    { id: uid(), name: 'Vendedor Demo', email: 'demo2@exemplo.invalid', phone: '11999990002', teamId: team.id, goal: 1000000, photo: null, active: true, createdAt: nowIso(), publicationsStartDate: todaySP() },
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
    ensureDataDirs();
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
      fs.writeFileSync(path.join(UPLOADS_DIR, storedName), bytes, { mode: 0o600 });
      db.documents.push({
        id: uid(), leadId: lead.id, category, fileName, mime,
        size: bytes.length, storedName, uploadedBy: 'demo', uploadedAt: nowIso(),
      });
    }
  } catch { /* seed sem documentos continua válido como demonstração */ }
}

let db;
/* Dados pessoais em repouso (M6): pastas 0700 e arquivos 0600, sem
 * depender da permissão padrão da hospedagem. Best-effort: sistema
 * que não aceita chmod não derruba o CRM. */
function ensureDataDirs() {
  fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  try { fs.mkdirSync(UPLOADS_DIR, { recursive: true, mode: 0o700 }); } catch { /* upload tenta de novo */ }
  for (const dir of [DATA_DIR, UPLOADS_DIR]) {
    try { fs.chmodSync(dir, 0o700); } catch { /* hospedagem sem chmod */ }
  }
}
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
/* Limpeza de órfãos em uploads (B4): arquivo sem metadado no banco
 * (crash entre gravar e apagar/substituir) é removido na subida do
 * servidor — só com mais de 24 h, só arquivo comum da pasta de
 * uploads e nunca com o banco bloqueado (aí não se sabe o que é
 * órfão). Referenciado no banco nunca é tocado. */
function cleanupOrphanUploads() {
  if (dbBlocked) return;
  let entries;
  try { entries = fs.readdirSync(UPLOADS_DIR, { withFileTypes: true }); }
  catch { return; }
  const referenced = new Set((db.documents || [])
    .map((d) => d && d.storedName && path.basename(d.storedName)).filter(Boolean));
  const cutoff = Date.now() - 24 * 60 * 60 * 1000;
  for (const entry of entries) {
    if (!entry.isFile() || referenced.has(entry.name)) continue;
    const filePath = path.join(UPLOADS_DIR, entry.name);
    try {
      if (fs.statSync(filePath).mtimeMs < cutoff) fs.unlinkSync(filePath);
    } catch { /* já sumiu/sem permissão: próximo boot tenta de novo */ }
  }
}
function loadDb() {
  ensureDataDirs(); // mkdir só aqui, não a cada save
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
      'commissions', 'payrollPayments', 'borderoChecks',
      'publications', 'publicationPauses']) {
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
      'surveys', 'activities', 'commissions', 'payrollPayments', 'borderoChecks',
      'publications', 'publicationPauses']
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
      + 'Para voltar: restaure um db.json válido nesta pasta e apague este marcador.\n', { mode: 0o600 });
    dbBlocked = true;
    db = emptyDb();
    console.error(`db.json ilegível (${err.message}); preservado em ${backup}; API bloqueada (503).`);
    return;
  }
  /* Contagem de publicações (2026-12-17): banco anterior ao recurso
     não gera dívida retroativa — a meta de 50/dia de quem já estava
     cadastrado começa a contar da subida desta versão. Lançamento
     atrasado anterior a essa data estende o início para trás. */
  const publicationsFeatureNew = db.publications === undefined
    && db.publicationPauses === undefined;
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
  if (publicationsFeatureNew) {
    for (const seller of db.sellers) {
      if (seller && !isDateStr(seller.publicationsStartDate)) {
        seller.publicationsStartDate = todaySP();
      }
    }
  }
  if (!Number.isInteger(db.celebrationSeq) || db.celebrationSeq < 0) db.celebrationSeq = 0;
  cleanupOrphanUploads();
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
  const fd = fs.openSync(tmp, 'w', 0o600);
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
/* Parâmetros do scrypt gravados com o hash (M5): hash novo nasce
 * versionado (passParams) e hash antigo, sem o campo, continua
 * conferindo pelos padrões históricos do Node (N=16384, r=8, p=1,
 * 64 bytes) — ninguém perde o login. Tetos na leitura: parâmetro
 * adulterado no banco não vira travamento do servidor no login. */
const SCRYPT_PARAMS = { v: 1, N: 16384, r: 8, p: 1, keylen: 64 };
function scryptParamsOf(user) {
  const raw = user && user.passParams;
  if (!raw || typeof raw !== 'object') return SCRYPT_PARAMS; // legado
  const { N, r, p, keylen } = raw;
  const ok = Number.isInteger(N) && N >= 1024 && N <= 65536
    && (N & (N - 1)) === 0
    && Number.isInteger(r) && r >= 1 && r <= 16
    && Number.isInteger(p) && p >= 1 && p <= 4
    && Number.isInteger(keylen) && keylen >= 32 && keylen <= 128
    && 128 * N * r * p <= 128 * 1024 * 1024;
  return ok ? { N, r, p, keylen } : null; // adulterado: não confere
}
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const { N, r, p, keylen } = SCRYPT_PARAMS;
  const passHash = crypto.scryptSync(password, salt, keylen,
    { N, r, p, maxmem: 64 * 1024 * 1024 }).toString('hex');
  return { salt, passHash, passParams: { ...SCRYPT_PARAMS } };
}
function verifyPassword(password, user) {
  const params = scryptParamsOf(user);
  if (!params || typeof user.salt !== 'string' || typeof user.passHash !== 'string') return false;
  const { N, r, p, keylen } = params;
  let candidate;
  try {
    candidate = crypto.scryptSync(password, user.salt, keylen,
      { N, r, p, maxmem: 256 * 1024 * 1024 });
  } catch { return false; }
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
    ensureDataDirs();
    fs.appendFileSync(AUDIT_FILE, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
  } catch (err) {
    console.error('Falha ao gravar auditoria:', err.message);
  }
}

/* ---- trava de código de acesso único (ACCESS_CODE) ----
   Se ACCESS_CODE estiver definida no ambiente, nada abre sem o código:
   nem tela, nem API. Código correto grava cookie assinado HttpOnly de
   180 dias. Sem a variável, comportamento atual intacto. O código nunca
   fica no código-fonte: só no ambiente do servidor. */
const ACCESS_CODE = typeof process.env.ACCESS_CODE === 'string' ? process.env.ACCESS_CODE.trim() : '';
const ACCESS_COOKIE = 'ss_access';
const ACCESS_MAX_AGE = 180 * 86400;
const accessAttempts = new Map();
function accessKey() { return crypto.createHash('sha256').update('ss-access:' + ACCESS_CODE).digest(); }
function accessCookieValue() {
  const exp = Date.now() + ACCESS_MAX_AGE * 1000;
  const sig = crypto.createHmac('sha256', accessKey()).update(String(exp)).digest('base64url');
  return `${exp}.${sig}`;
}
function accessCookieOk(req) {
  if (!ACCESS_CODE) return true;
  const cookie = req.headers.cookie || '';
  let value = '';
  for (const part of cookie.split(';')) {
    const [name, ...rest] = part.trim().split('=');
    if (name === ACCESS_COOKIE) value = rest.join('=');
  }
  const [exp, sig] = value.split('.');
  if (!exp || !sig || !(Number(exp) > Date.now())) return false;
  const expected = crypto.createHmac('sha256', accessKey()).update(exp).digest('base64url');
  const a = Buffer.from(sig), b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function accessCodeOk(candidate) {
  if (typeof candidate !== 'string' || !candidate) return false;
  const a = crypto.createHash('sha256').update(candidate).digest();
  const b = crypto.createHash('sha256').update(ACCESS_CODE).digest();
  return crypto.timingSafeEqual(a, b);
}
function accessGateHtml(error) {
  return `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SS Capital Prime — Código de acesso</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#061426;color:#fff;font-family:system-ui,sans-serif;padding:20px;box-sizing:border-box}
.card{width:min(380px,100%);text-align:center;background:#0d2138;border:1px solid #2d5a78;border-radius:20px;padding:32px 26px}
.logo{width:min(240px,70vw);margin:0 auto 10px;display:block}
h1{font-size:22px;margin:8px 0 4px}p{color:#cbe1f5;font-size:15px}
input{width:100%;box-sizing:border-box;padding:14px;font-size:17px;border-radius:12px;border:1px solid #2d5a78;background:#061426;color:#fff;text-align:center;margin:14px 0}
button{width:100%;padding:14px;font-size:17px;font-weight:700;border:0;border-radius:12px;background:#d4af37;color:#061426;cursor:pointer}
.erro{color:#ff9c9c;font-weight:600}</style></head><body>
<form class="card" method="POST" action="/access-code">
<img class="logo" src="/logo-ss-empreendimentos.png" alt="SS Capital Prime Empreendimentos">
<h1>Código de acesso</h1><p>Digite o código da empresa para entrar.</p>
${error ? '<p class="erro">Código incorreto. Tente de novo.</p>' : ''}
<input name="code" type="password" autocomplete="off" autofocus required placeholder="Código de acesso">
<button type="submit">Entrar</button></form></body></html>`;
}
function readSmallBody(req) {
  return new Promise((resolve) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > 8192) { req.destroy(); resolve(''); } else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', () => resolve(''));
  });
}
/* Retorna true se a requisição foi tratada pela trava. */
async function accessGate(req, res, pathname) {
  if (!ACCESS_CODE || accessCookieOk(req)) return false;
  if (req.method === 'GET' && pathname === '/logo-ss-empreendimentos.png') return false;
  const ip = (req.socket && req.socket.remoteAddress) || 'sem-ip';
  if (pathname === '/access-code' && req.method === 'POST') {
    const rec = accessAttempts.get(ip);
    if (rec && rec.count >= 8 && Date.now() - rec.firstAt < 10 * 60 * 1000) {
      res.writeHead(429, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(accessGateHtml(true)); return true;
    }
    const raw = await readSmallBody(req);
    let candidate = '';
    try { candidate = JSON.parse(raw).code || ''; } catch { candidate = new URLSearchParams(raw).get('code') || ''; }
    if (accessCodeOk(candidate)) {
      accessAttempts.delete(ip);
      const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
      const secure = proto === 'https' ? '; Secure' : '';
      res.writeHead(303, { Location: '/', 'Cache-Control': 'no-store',
        'Set-Cookie': `${ACCESS_COOKIE}=${accessCookieValue()}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${ACCESS_MAX_AGE}${secure}` });
      res.end(); return true;
    }
    if (!rec || Date.now() - rec.firstAt > 10 * 60 * 1000) accessAttempts.set(ip, { count: 1, firstAt: Date.now() });
    else rec.count++;
    res.writeHead(401, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(accessGateHtml(true)); return true;
  }
  if (pathname.startsWith('/api/')) {
    res.writeHead(401, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify({ error: 'Digite o código de acesso da empresa para entrar.', accessCodeRequired: true }));
    return true;
  }
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(accessGateHtml(false)); return true;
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
  const { passHash, salt, passParams, ...rest } = user;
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
    /* 404, não 403 (B3): registro de outro vendedor responde igual a
     * registro inexistente — não confirma que o cliente existe. */
    throw notFound('Registro não encontrado.');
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
/* Assinatura real da imagem (B1): o tipo declarado na data URL tem
 * que bater com os magic bytes — foto/logo disfarçada não entra. */
function imageBytesMatch(kind, bytes) {
  if (!bytes || bytes.length < 12) return false;
  if (kind === 'jpeg') return bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
  if (kind === 'png') return bytes[0] === 0x89 && bytes.subarray(1, 4).toString('latin1') === 'PNG';
  if (kind === 'webp') return bytes.subarray(0, 4).toString('latin1') === 'RIFF'
    && bytes.subarray(8, 12).toString('latin1') === 'WEBP';
  return false;
}
function decodeImageDataUrl(value) {
  const match = typeof value === 'string'
    ? value.match(/^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/]+={0,2})$/)
    : null;
  if (!match || match[2].length % 4 !== 0) return null;
  const bytes = Buffer.from(match[2], 'base64');
  return imageBytesMatch(match[1], bytes) ? bytes : null;
}
function imageOrNull(value, label) {
  if (value === undefined) return undefined;
  if (value === null || value === '') return null;
  // Só data URL JPG/PNG/WebP em base64: sem https (SSRF/rastreio) e sem SVG (script).
  if (typeof value !== 'string' || value.length > MAX_IMAGE_CHARS || !decodeImageDataUrl(value)) {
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
  /* Tamanho antes da assinatura: foto enorme mantém a mensagem
   * de tamanho mesmo se o conteúdo também for inválido. */
  const approxBytes = typeof value === 'string' ? Math.floor(value.length * 3 / 4) : 0;
  if (approxBytes > MAX_PROFILE_PHOTO_BYTES) {
    throw bad('Foto muito grande. Escolha uma imagem menor (até 750 KB depois da redução).');
  }
  const bytes = decodeImageDataUrl(value);
  if (!bytes) {
    throw bad('Foto inválida. Envie uma imagem JPG, PNG ou WebP.');
  }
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
  /* Indicação (pedido do Flavio, 2026-12-18): quem indicou fica no
     cadastro do cliente — nome livre e, quando der, vínculo com um
     cliente já cadastrado — e acompanha a venda fechada. */
  set('referredByName', body.referredByName !== undefined
    ? capStr(body.referredByName, 160, 'Indicado por') : undefined);
  set('referredByLeadId', body.referredByLeadId !== undefined
    ? (str(body.referredByLeadId) || null) : undefined);
  if (lead.referredByLeadId) {
    if (lead.id && lead.referredByLeadId === lead.id) {
      throw bad('O cliente não pode ser indicado por ele mesmo. Confira quem indicou.');
    }
    const referrer = db.leads.find((x) => x.id === lead.referredByLeadId);
    if (!referrer) throw bad('Cliente que indicou não encontrado. Confira o cadastro de quem indicou.');
    if (!str(lead.referredByName)) lead.referredByName = referrer.name;
  }
  if (body.source !== undefined && lead.source !== 'indicacao') {
    lead.referredByName = '';
    lead.referredByLeadId = null;
  }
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
    referredByName: '', referredByLeadId: null,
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
/* Origem/indicação da venda: fotografia do cadastro do cliente no
 * fechamento (source + quem indicou), p/ o controle de quem mais
 * fecha por indicação não depender de edição posterior do lead.
 * Venda antiga sem fotografia herda a origem atual do lead. */
function referralOfLead(lead) {
  if (!lead) return { source: 'captacao_propria', referredByName: '', referredByLeadId: null };
  const source = SOURCES.includes(lead.source) ? lead.source : 'captacao_propria';
  return {
    source,
    referredByName: source === 'indicacao' ? str(lead.referredByName) : '',
    referredByLeadId: source === 'indicacao' ? (str(lead.referredByLeadId) || null) : null,
  };
}
function referralOfSale(sale, leadByIdMap) {
  if (sale && SOURCES.includes(sale.source)) {
    return {
      source: sale.source,
      referredByName: sale.source === 'indicacao' ? str(sale.referredByName) : '',
      referredByLeadId: sale.source === 'indicacao'
        ? (str(sale.referredByLeadId) || null) : null,
    };
  }
  const lead = sale && leadByIdMap ? leadByIdMap.get(sale.leadId) : null;
  return referralOfLead(lead);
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
  /* Origem/indicação: o fechamento pode corrigir (source/indicado
   * por no corpo); sem isso, a venda carrega a origem do cliente. */
  if (body.source !== undefined || body.referredByName !== undefined
      || body.referredByLeadId !== undefined) {
    sale.source = body.source !== undefined
      ? enumOr(body.source, SOURCES, referralOfLead(lead).source, 'Captação')
      : (SOURCES.includes(sale.source) ? sale.source : referralOfLead(lead).source);
    if (body.referredByName !== undefined) {
      sale.referredByName = capStr(body.referredByName, 160, 'Indicado por');
    } else if (sale.referredByName === undefined) {
      sale.referredByName = referralOfLead(lead).referredByName;
    }
    if (body.referredByLeadId !== undefined) {
      sale.referredByLeadId = str(body.referredByLeadId) || null;
    } else if (sale.referredByLeadId === undefined) {
      sale.referredByLeadId = referralOfLead(lead).referredByLeadId;
    }
    if (sale.referredByLeadId) {
      if (lead && sale.referredByLeadId === lead.id) {
        throw bad('O cliente não pode ser indicado por ele mesmo. Confira quem indicou.');
      }
      const referrer = db.leads.find((x) => x.id === sale.referredByLeadId);
      if (!referrer) throw bad('Cliente que indicou não encontrado. Confira o cadastro de quem indicou.');
      if (!str(sale.referredByName)) sale.referredByName = referrer.name;
    }
    if (sale.source !== 'indicacao') {
      sale.referredByName = '';
      sale.referredByLeadId = null;
    }
  } else {
    Object.assign(sale, referralOfLead(lead));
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


/* ---------- Publicações dos vendedores (regra do Flavio, 2026-12-17) ----------
 * Todo vendedor faz 50 publicações por dia útil, divididas entre
 * TikTok, Facebook/Marketplace, Instagram, WhatsApp e Outras redes.
 * No fim do dia ele lança quantas fez em cada canal; fica salvo com
 * data, hora e nome, e vendedor não apaga. Não completou: o que
 * faltou vira saldo devedor e a meta do próximo dia útil é
 * 50 + saldo (fez 40 numa meta de 50 → amanhã a meta é 60; zerou o
 * saldo, volta para 50). Excesso NÃO abate o dia seguinte.
 * Fim de semana e dia pausado pela gestão (folga/férias/atestado)
 * não geram meta nova, mas lançamento nesses dias abate o saldo.
 * Lançamento de dia anterior entra marcado como atrasado; corrigir
 * o mesmo dia guarda o lançamento anterior em `corrections` e na
 * auditoria — o original nunca some. */
const PUBLICATION_DAILY_GOAL = 50;
const PUBLICATION_ALERT_BALANCE = 100;
const PUBLICATION_CHANNELS = [
  { id: 'tiktok', label: 'TikTok' },
  { id: 'facebook', label: 'Facebook/Marketplace' },
  { id: 'instagram', label: 'Instagram' },
  { id: 'whatsapp', label: 'WhatsApp' },
  { id: 'outras', label: 'Outras redes' },
];
const publicationEntriesOf = (sellerId) => (db.publications || [])
  .filter((e) => e && e.sellerId === sellerId && isDateStr(e.date));
const publicationPausesOf = (sellerId) => (db.publicationPauses || [])
  .filter((e) => e && e.sellerId === sellerId && isDateStr(e.date));
const isPublicationWorkday = (dateStr) => {
  const dow = new Date(`${dateStr}T12:00:00Z`).getUTCDay();
  return dow >= 1 && dow <= 5; // segunda a sexta
};
function publicationStartDate(seller) {
  const dates = [];
  if (isDateStr(seller.publicationsStartDate)) dates.push(seller.publicationsStartDate);
  const created = dateInSP(seller.createdAt);
  if (isDateStr(created) && !isDateStr(seller.publicationsStartDate)) dates.push(created);
  for (const e of publicationEntriesOf(seller.id)) dates.push(e.date);
  for (const e of publicationPausesOf(seller.id)) dates.push(e.date);
  dates.sort();
  return dates[0] || todaySP();
}
/* Livro do saldo dia a dia, do início da contagem até `untilDate`:
 * meta do dia = saldo anterior + 50 (0 em fim de semana/pausa);
 * saldo no fim do dia = max(0, meta − feitas). Dia útil passado sem
 * lançamento conta 0 feitas e acumula os 50. */
function publicationLedger(seller, untilDate) {
  const start = publicationStartDate(seller);
  const byDate = new Map(publicationEntriesOf(seller.id).map((e) => [e.date, e]));
  const pauseByDate = new Map(publicationPausesOf(seller.id).map((e) => [e.date, e]));
  const rows = [];
  let balance = 0;
  let date = start <= untilDate ? start : untilDate;
  for (let guard = 0; guard < 3660 && date <= untilDate; guard += 1) {
    const entry = byDate.get(date) || null;
    const pause = pauseByDate.get(date) || null;
    const workday = isPublicationWorkday(date);
    const base = workday && !pause ? PUBLICATION_DAILY_GOAL : 0;
    const goal = balance + base;
    const done = entry ? Math.max(0, Math.round(numOr(entry.total, 0))) : 0;
    const balanceAfter = Math.max(0, goal - done);
    rows.push({
      date, workday, paused: !!pause,
      pauseReason: pause ? str(pause.reason) : '',
      base, goal, done,
      launched: !!entry, late: !!(entry && entry.late),
      missing: balanceAfter, excess: Math.max(0, done - goal),
      balanceBefore: balance, balanceAfter,
    });
    balance = balanceAfter;
    date = addDays(date, 1);
  }
  return rows;
}
function publicationSummaryRow(seller, today) {
  const ledger = publicationLedger(seller, today);
  const todayRow = ledger.find((r) => r.date === today) || {
    date: today, workday: isPublicationWorkday(today), paused: false,
    base: isPublicationWorkday(today) ? PUBLICATION_DAILY_GOAL : 0,
    goal: 0, done: 0, launched: false, late: false, missing: 0,
    balanceBefore: 0, balanceAfter: 0,
  };
  /* Saldo atual: o que já venceu. Hoje ainda não lançado não vira
   * dívida antes do fim do dia — entra no saldo quando o dia fecha
   * (ou quando o vendedor lança faltando). */
  const balance = todayRow.launched ? todayRow.balanceAfter : todayRow.balanceBefore;
  let streak = 0;
  for (let i = ledger.length - 1; i >= 0; i -= 1) {
    const row = ledger[i];
    if (!row.base) continue; // fim de semana/pausa não quebra nem soma
    if (row.date === today && !row.launched) continue; // dia ainda aberto
    if (row.done >= row.goal) streak += 1;
    else break;
  }
  return {
    sellerId: seller.id, name: seller.name, teamId: seller.teamId || null,
    active: seller.active !== false,
    startDate: publicationStartDate(seller),
    todayGoal: todayRow.goal, todayBase: todayRow.base,
    todayDone: todayRow.done, todayLaunched: todayRow.launched,
    todayPaused: todayRow.paused, todayWorkday: todayRow.workday,
    balanceBeforeToday: todayRow.balanceBefore,
    missingToday: Math.max(0, todayRow.goal - todayRow.done),
    balance, nextGoal: PUBLICATION_DAILY_GOAL + Math.max(0, todayRow.goal - todayRow.done),
    alert: balance >= PUBLICATION_ALERT_BALANCE,
    streak,
    history: ledger.slice(-21).reverse(),
  };
}
function publicationChart(sellers, start, end) {
  const rows = sellers.map((seller) => {
    const channels = {};
    for (const ch of PUBLICATION_CHANNELS) channels[ch.id] = 0;
    let total = 0; let launchedDays = 0;
    for (const entry of publicationEntriesOf(seller.id)) {
      if (entry.date < start || entry.date > end) continue;
      launchedDays += 1;
      for (const ch of PUBLICATION_CHANNELS) {
        const value = Math.max(0, Math.round(numOr(entry.channels && entry.channels[ch.id], 0)));
        channels[ch.id] += value;
        total += value;
      }
    }
    return {
      sellerId: seller.id, name: seller.name, teamId: seller.teamId || null,
      active: seller.active !== false, channels, total, launchedDays,
    };
  }).sort((a, b) => b.total - a.total
    || String(a.name).localeCompare(String(b.name), 'pt-BR'));
  return { start, end, rows };
}
/* Payload da aba Publicações já filtrado por permissão: vendedor só
 * o dele; gestão e administrativo veem todos (só contagem, nenhum
 * dado de cliente). Quem não lançou aparece zerado no gráfico. */
function publicationsPayload(user, month) {
  const today = todaySP();
  const visible = isVendedor(user)
    ? db.sellers.filter((s) => s.id === user.sellerId)
    : db.sellers.filter((s) => s.active !== false
      || publicationEntriesOf(s.id).length > 0);
  const visibleIds = new Set(visible.map((s) => s.id));
  const weekStart = weekStartMonday(today);
  const monthStart = `${month}-01`;
  const monthEnd = addDays(`${shiftMonth(month, 1)}-01`, -1);
  return {
    dailyGoal: PUBLICATION_DAILY_GOAL,
    alertBalance: PUBLICATION_ALERT_BALANCE,
    channels: PUBLICATION_CHANNELS,
    today,
    entries: (db.publications || [])
      .filter((e) => visibleIds.has(e.sellerId))
      .slice().sort((a, b) => String(b.date).localeCompare(String(a.date))
        || String(b.createdAt || '').localeCompare(String(a.createdAt || ''))),
    pauses: (db.publicationPauses || [])
      .filter((e) => visibleIds.has(e.sellerId))
      .slice().sort((a, b) => String(b.date).localeCompare(String(a.date))),
    summary: visible.map((s) => publicationSummaryRow(s, today))
      .sort((a, b) => b.balance - a.balance || b.missingToday - a.missingToday
        || String(a.name).localeCompare(String(b.name), 'pt-BR')),
    chart: {
      dia: { period: 'dia', ...publicationChart(visible, today, today) },
      semana: { period: 'semana', ...publicationChart(visible, weekStart, addDays(weekStart, 6)) },
      mes: { period: 'mes', ...publicationChart(visible, monthStart, monthEnd) },
    },
  };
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

  /* Controle de indicação (pedido do Flavio, 2026-12-18): quem mais
   * fecha por indicação no ciclo — só venda real APROVADA conta,
   * igual ao ranking. Vendedor enxerga só o dele; gestor e
   * administrativo veem todos (administrativo só lê). Também quem
   * mais indica: clientes que mais trouxeram fechamento aprovado. */
  const referrals = (() => {
    const leadByIdMap = new Map(db.leads.map((l) => [l.id, l]));
    const inScope = (sellerId) => !isVendedor(user)
      || (!!user.sellerId && sellerId === user.sellerId);
    const referralSales = approvedReal.filter((s) => inScope(s.sellerId)
      && referralOfSale(s, leadByIdMap).source === 'indicacao');
    const bySellerMap = new Map();
    const referrerMap = new Map();
    for (const sale of referralSales) {
      const ref = referralOfSale(sale, leadByIdMap);
      const row = bySellerMap.get(sale.sellerId)
        || { count: 0, total: 0 };
      row.count += 1;
      row.total += numOr(sale.value, 0);
      bySellerMap.set(sale.sellerId, row);
      const referrerName = ref.referredByName || 'Indicação sem nome registrado';
      /* Mesmo indicador com vínculo num cliente e só nome em outro
         soma junto: a chave é o nome normalizado. */
      const key = referrerName.toLocaleLowerCase('pt-BR');
      const who = referrerMap.get(key)
        || { name: referrerName, leadId: ref.referredByLeadId, count: 0, total: 0 };
      who.count += 1;
      who.total += numOr(sale.value, 0);
      referrerMap.set(key, who);
    }
    const byName = (a, b) => String(a.name).localeCompare(String(b.name), 'pt-BR');
    return {
      month,
      scope: isVendedor(user) ? 'proprio' : 'empresa',
      totalCount: referralSales.length,
      totalValue: referralSales.reduce((sum, s) => sum + numOr(s.value, 0), 0),
      bySeller: db.sellers
        .filter((seller) => inScope(seller.id)
          && (seller.active || bySellerMap.has(seller.id)))
        .map((seller) => {
          const row = bySellerMap.get(seller.id) || { count: 0, total: 0 };
          return {
            sellerId: seller.id, name: seller.name, teamId: seller.teamId,
            count: row.count, quotas: row.count, total: row.total,
          };
        })
        .sort((a, b) => b.count - a.count || b.total - a.total || byName(a, b)),
      topReferrers: [...referrerMap.values()]
        .sort((a, b) => b.count - a.count || b.total - a.total || byName(a, b))
        .slice(0, 10),
    };
  })();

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
    ranking, teamRanking, activityRankings, charts, referrals, followUps,
    publications: publicationsPayload(user, month),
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
    /* Mesma resposta de senha errada (B3): senha certa em conta
     * desativada não confirma e-mail+senha para quem está sondando.
     * O motivo real fica só na auditoria. */
    audit('login.failure', user, { email, reason: 'inactive' });
    throw new HttpError(401, 'E-mail ou senha incorretos.');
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
  'segment', 'credit', 'source', 'referredByName', 'referredByLeadId',
  'administradoraId', 'group', 'quota', 'notes',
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
    ensureDataDirs();
    fs.writeFileSync(path.join(UPLOADS_DIR, storedName), bytes, { mode: 0o600 });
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


// Publicações dos vendedores (50/dia, saldo acumula) -----------------------
function publicationChannelCounts(body) {
  const raw = body.channels && typeof body.channels === 'object' ? body.channels : body;
  const channels = {};
  let total = 0;
  for (const ch of PUBLICATION_CHANNELS) {
    const value = raw[ch.id];
    if (value === undefined || value === null || value === '') { channels[ch.id] = 0; continue; }
    const n = num(value);
    if (n === null || !Number.isInteger(n) || n < 0 || n > 1000) {
      throw bad(`Quantidade de publicações em ${ch.label} inválida. Use um número inteiro de 0 a 1000.`);
    }
    channels[ch.id] = n;
    total += n;
  }
  return { channels, total };
}
/* Links opcionais das publicações: repetido no mesmo dia pelo mesmo
 * vendedor não entra duas vezes (volta em repeatedLinks p/ a tela
 * avisar), sem travar o lançamento pelos números. */
function publicationLinks(body) {
  let list = [];
  if (Array.isArray(body.links)) list = body.links;
  else if (typeof body.links === 'string') list = body.links.split(/[\n,;]+/);
  if (list.length > 100) throw bad('Links demais. Cole no máximo 100 links por lançamento.');
  const seen = new Set(); const links = []; const repeatedLinks = [];
  for (const item of list) {
    const link = capStr(item, 500, 'Link da publicação');
    if (!link) continue;
    if (!/^https?:\/\/[^\s]+$/i.test(link)) {
      throw bad('Link de publicação inválido. Cole o endereço completo, começando com https://');
    }
    const key = link.toLowerCase().replace(/\/+$/, '');
    if (seen.has(key)) { repeatedLinks.push(link); continue; }
    seen.add(key);
    links.push(link);
  }
  return { links, repeatedLinks };
}
function publicationSellerForWrite(user, body) {
  requireNotAdministrativo(user);
  if (isVendedor(user)) {
    requireSellerLink(user);
    if (body.sellerId && str(body.sellerId) !== user.sellerId) {
      throw notFound('Registro não encontrado.');
    }
    return findOr404(db.sellers, user.sellerId, 'Vendedor');
  }
  const sellerId = str(body.sellerId);
  if (!sellerId) throw bad('Selecione o vendedor do lançamento.');
  return findOr404(db.sellers, sellerId, 'Vendedor');
}
route('POST', '/api/publications', (req, res, body) => {
  const user = requireUser(req);
  const seller = publicationSellerForWrite(user, body || {});
  const today = todaySP();
  const date = str(body.date) || today;
  if (!isDateStr(date)) throw bad('Data do lançamento inválida.');
  if (date > today) throw bad('Não dá para lançar publicação de dia futuro.');
  if (date < addDays(today, -366)) throw bad('Lançamento muito antigo. Fale com o gestor para conferir.');
  const existing = (db.publications || [])
    .find((e) => e.sellerId === seller.id && e.date === date) || null;
  if (seller.active === false && !existing) {
    throw bad('Este vendedor está desligado e não recebe lançamento novo de publicações.');
  }
  const { channels, total } = publicationChannelCounts(body || {});
  const { links, repeatedLinks } = publicationLinks(body || {});
  const at = nowIso();
  let entry;
  if (existing) {
    /* Correção do mesmo dia: o lançamento anterior fica guardado em
     * corrections (quem corrigiu e quando) — nada é apagado. */
    if (!Array.isArray(existing.corrections)) existing.corrections = [];
    existing.corrections.push({
      at, byUserId: user.id, byName: user.name,
      previousChannels: existing.channels || {}, previousTotal: existing.total || 0,
      previousLinks: existing.links || [],
    });
    existing.channels = channels;
    existing.total = total;
    existing.links = links;
    existing.late = !!existing.late || date < today;
    existing.updatedAt = at;
    existing.updatedByUserId = user.id;
    existing.updatedByName = user.name;
    entry = existing;
  } else {
    entry = {
      id: uid(), sellerId: seller.id, sellerName: seller.name, date,
      channels, total, links, late: date < today, corrections: [],
      createdByUserId: user.id, createdByName: user.name,
      createdAt: at, updatedAt: at,
      updatedByUserId: user.id, updatedByName: user.name,
    };
    if (!Array.isArray(db.publications)) db.publications = [];
    db.publications.push(entry);
  }
  saveDb();
  audit(existing ? 'publication.corrected' : 'publication.created', user, {
    publicationId: entry.id, sellerId: seller.id, date, total, late: entry.late,
  });
  const ledger = publicationLedger(seller, today);
  const dayRow = ledger.find((r) => r.date === date) || { goal: total, missing: 0 };
  const summary = publicationSummaryRow(seller, today);
  const missing = Math.max(0, dayRow.goal - total);
  let nextDate = addDays(date, 1);
  while (!isPublicationWorkday(nextDate)
    || publicationPausesOf(seller.id).some((x) => x.date === nextDate)) {
    nextDate = addDays(nextDate, 1);
  }
  const nextGoal = PUBLICATION_DAILY_GOAL + missing;
  const message = date === today
    ? (missing > 0
      ? `Faltaram ${missing}. Sua meta de ${nextDate === addDays(today, 1) ? 'amanhã' : 'do próximo dia útil'} é ${nextGoal}.`
      : `Meta batida! Sua meta de ${nextDate === addDays(today, 1) ? 'amanhã' : 'do próximo dia útil'} é ${nextGoal}.`)
    : (missing > 0
      ? `Lançamento atrasado salvo. Faltaram ${missing} naquele dia. Sua meta de hoje é ${summary.todayGoal}.`
      : `Lançamento atrasado salvo. Meta daquele dia batida. Sua meta de hoje é ${summary.todayGoal}.`);
  return {
    status: existing ? 200 : 201,
    body: {
      entry, corrected: !!existing, goal: dayRow.goal, done: total,
      missing, balance: summary.balance, nextGoal, nextDate,
      todayGoal: summary.todayGoal, message, repeatedLinks,
    },
  };
});
route('POST', '/api/publications/pause', (req, res, body) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor pausa a meta de publicações (folga, férias ou atestado).');
  const seller = findOr404(db.sellers, str(body.sellerId), 'Vendedor');
  const date = str(body.date) || todaySP();
  if (!isDateStr(date)) throw bad('Data da pausa inválida.');
  if (date > addDays(todaySP(), 366)) throw bad('Pausa muito distante. Confira a data.');
  if (date < addDays(todaySP(), -366)) throw bad('Pausa muito antiga. Confira a data.');
  if (!Array.isArray(db.publicationPauses)) db.publicationPauses = [];
  if (db.publicationPauses.some((x) => x.sellerId === seller.id && x.date === date)) {
    throw new HttpError(409, 'Este dia já está pausado para este vendedor.');
  }
  const pause = {
    id: uid(), sellerId: seller.id, sellerName: seller.name, date,
    reason: capStr(body.reason, 200, 'Motivo da pausa') || 'Folga/férias/atestado',
    createdByUserId: user.id, createdByName: user.name, createdAt: nowIso(),
  };
  db.publicationPauses.push(pause);
  saveDb();
  audit('publication.paused', user, { pauseId: pause.id, sellerId: seller.id, date });
  return { status: 201, body: pause };
});
route('DELETE', '/api/publications/pause/:id', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor desfaz a pausa da meta de publicações.');
  const pause = findOr404(db.publicationPauses || [], params.id, 'Pausa');
  db.publicationPauses = db.publicationPauses.filter((x) => x.id !== pause.id);
  saveDb();
  audit('publication.pause_removed', user, {
    pauseId: pause.id, sellerId: pause.sellerId, date: pause.date,
  });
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
    publicationsStartDate: todaySP(),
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
    || (db.publications || []).some((x) => x.sellerId === seller.id)
    || (db.publicationPauses || []).some((x) => x.sellerId === seller.id)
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
    'payrollPayments', 'borderoChecks', 'celebrations',
    'publications', 'publicationPauses']) {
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
    /* Microfone liberado só p/ a própria origem (gravação da
     * pré-checagem); câmera/localização/pagamento/USB desligados. */
    'Permissions-Policy': 'camera=(), geolocation=(), payment=(), usb=(), microphone=(self)',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
  };
  const proto = str(req && req.headers['x-forwarded-proto']).split(',')[0].trim().toLowerCase();
  /* HSTS também quando CRM_COOKIE_SECURE=1 declara produção HTTPS
   * (M3), sem depender só do header do proxy. */
  if (proto === 'https' || process.env.CRM_COOKIE_SECURE === '1') {
    headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
  }
  return headers;
}
const acceptsGzip = (req) => /\bgzip\b/.test(str(req && req.headers['accept-encoding']));
const acceptsBrotli = (req) => /\bbr\b/.test(str(req && req.headers['accept-encoding']));

function sendJson(req, res, status, payload) {
  let body = Buffer.from(JSON.stringify(payload));
  const headers = {
    ...securityHeaders(req),
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    Vary: 'Accept-Encoding',
  };
  // JSON grande (state com fotos) vai comprimido quando o cliente aceita:
  // brotli (qualidade 5, rápido) ganha do gzip; gzip é a reserva.
  if (body.length > 1024 && acceptsBrotli(req)) {
    body = zlib.brotliCompressSync(body, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 5 } });
    headers['Content-Encoding'] = 'br';
  } else if (body.length > 1024 && acceptsGzip(req)) {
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
// teste só sobe arquivos de texto UTF-8, então o PNG transparente não
// pode depender de arquivo binário no repositório. A fonte continua sendo
// public/logo-ss-empreendimentos.png; se a logo mudar, regenere o bloco
// entre os marcadores a partir desse arquivo (ver README, "Publicar").
// BEGIN LOGO_SS_EMPREENDIMENTOS_PNG_BASE64
const LOGO_SS_EMPREENDIMENTOS_PNG_BASE64 = [
  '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',
].join('');
// END LOGO_SS_EMPREENDIMENTOS_PNG_BASE64
const EMBEDDED_STATIC_FILES = {
  'logo-ss-empreendimentos.png': Buffer.from(LOGO_SS_EMPREENDIMENTOS_PNG_BASE64, 'base64'),
};
const STATIC_FILES = {
  '/': { file: 'index.html', type: 'text/html; charset=utf-8', gzip: true },
  '/index.html': { file: 'index.html', type: 'text/html; charset=utf-8', gzip: true },
  '/app.js': { file: 'app.js', type: 'text/javascript; charset=utf-8', gzip: true },
  '/styles.css': { file: 'styles.css', type: 'text/css; charset=utf-8', gzip: true },
  '/banner-predio.jpg': { file: 'banner-predio.jpg', type: 'image/jpeg', gzip: false },
  // Logo nova do Flavio (2026-12-14): SS + CAPITAL PRIME
  // EMPREENDIMENTOS em PNG de fundo transparente, integrada à tela.
  '/logo-ss-empreendimentos.png': { file: 'logo-ss-empreendimentos.png', type: 'image/png', gzip: false },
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
        /((?:href|src)=")(app\.js|styles\.css|banner-predio\.jpg|logo-ss-empreendimentos\.png|celebration-sale\.mp3|celebration-goal\.mp3|race-launch\.mp3|race-start\.mp3|race-pass\.mp3)(?:\?v=[^"]*)?(")/g,
        (match, pre, file, post) => (versions[file] ? `${pre}${file}?v=${versions[file]}${post}` : match),
      ), 'utf8');
    }
    byFile.set(spec.file, content && {
      content,
      gzipped: spec.gzip ? zlib.gzipSync(content, { level: 9 }) : null,
      // Brotli pré-computado no boot (qualidade máxima, custo único):
      // app.js+styles.css caem ~35 KB a menos que no gzip.
      brotlied: spec.gzip ? zlib.brotliCompressSync(content, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 11 } }) : null,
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
  if (asset.brotlied && acceptsBrotli(req)) {
    body = asset.brotlied; // nunca comprime o jpg/mp3 (já comprimidos)
    headers['Content-Encoding'] = 'br';
  } else if (asset.gzipped && acceptsGzip(req)) {
    body = asset.gzipped;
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
  /* Replay com corte por idade (M11): TV offline a tarde inteira
   * não enfileira dezenas de festas velhas ao reconectar — só
   * comemora o que aconteceu nos últimos 2 minutos. O cursor
   * continua avançando pelo hello/seq, sem repetir depois. */
  const replayCutoff = Date.now() - 2 * 60 * 1000;
  for (const event of db.celebrations || []) {
    const at = Date.parse(event.at || '');
    if (event.id > cursor && Number.isFinite(at) && at >= replayCutoff
      && !(tab && event.originTab === tab)) {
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

/* CSRF (M4): além do SameSite=Lax, mutação na API exige
 * Content-Type JSON (upload binário é a exceção, com cabeçalhos
 * próprios) e, quando o navegador manda Origin/Referer, ele tem
 * que ser da mesma origem. Formulário de outro site não consegue
 * mandar JSON sem preflight — e preflight aqui não é liberado. */
function assertSameOriginMutation(req, { json = true } = {}) {
  if (json) {
    const type = str(req.headers['content-type']).split(';')[0].trim().toLowerCase();
    if (type !== 'application/json') {
      throw new HttpError(415, 'Formato de envio não aceito. Atualize a página e tente de novo.');
    }
  }
  const host = str(req.headers.host).toLowerCase();
  for (const header of ['origin', 'referer']) {
    const raw = str(req.headers[header]);
    if (!raw) continue;
    let originHost = '';
    try { originHost = new URL(raw).host.toLowerCase(); } catch { originHost = ''; }
    if (!originHost || (host && originHost !== host)) {
      throw forbidden('Pedido recusado por segurança. Atualize a página e tente de novo.');
    }
    break; /* Origin presente e válido basta */
  }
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
  if (await accessGate(req, res, pathname)) return;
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
  if (uploadMatch) {
    assertSameOriginMutation(req, { json: false });
    return handleDocumentUpload(req, res, uploadMatch[1]);
  }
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
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) assertSameOriginMutation(req);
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
