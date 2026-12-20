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
 * sem CRM_TRUST_PROXY=1 vale o endereço real da conexão (socket).
 * Com proxy, vale o ÚLTIMO IP da lista: é o que o proxy anexa ao
 * receber a conexão; os anteriores podem ter sido forjados pelo
 * cliente antes de chegar ao proxy. */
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

/* E-mail: domínio sem ponto duplo nem rótulo vazio (a@b..com fora),
 * rótulos alfanuméricos/hífen sem começar/terminar em hífen, TLD 2+. */
const validEmail = (v) => {
  const text = str(v);
  const at = text.lastIndexOf('@');
  if (at <= 0 || at !== text.indexOf('@')) return false;
  const local = text.slice(0, at);
  const labels = text.slice(at + 1).split('.');
  return local.length <= 64 && !/\s/.test(text)
    && !local.startsWith('.') && !local.endsWith('.') && !local.includes('..')
    && labels.length >= 2
    && labels.every((label) => /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(label))
    && /^[A-Za-z]{2,}$/.test(labels[labels.length - 1]);
};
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

/** CPF digitado: vazio fica vazio (cadastro incompleto é da trava);
 *  mais de 11 dígitos é erro de digitação — recusa, nunca trunca
 *  silenciosamente p/ um CPF diferente do digitado. */
function cpfField(v, label = 'CPF') {
  const raw = str(v);
  if (!raw) return '';
  const only = digits(raw);
  if (only.length > 11) {
    throw bad(`${label} inválido: tem mais de 11 dígitos. Confira o número digitado.`);
  }
  return only;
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
    /* Elemento mínimo de cada coleção: item que não é objeto (null,
       número, texto solto) ou sem id/chave mínima derrubaria rotas
       depois com 500. Na carga, cai no mesmo bloqueio 503 de banco
       corrompido, com o original preservado p/ recuperação manual.
       Só o mínimo estrutural — campo de negócio faltando continua
       sendo tratado pelas rotas/travas, sem bloquear base antiga. */
    const isRecord = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
    const isId = (v) => typeof v === 'string' && !!v;
    const isIdOrNull = (v) => v === null || v === undefined || isId(v);
    const invalidCollection = (key) => {
      throw new Error(`coleção ${key} com elemento inválido`);
    };
    for (const key of ['sellers', 'teams', 'leads', 'sales', 'surveys',
      'activities', 'administradoras', 'documents', 'commissions',
      'payrollPayments', 'borderoChecks', 'publications',
      'publicationPauses']) {
      if (!Array.isArray(db[key])) continue;
      for (const item of db[key]) {
        if (!isRecord(item) || !isId(item.id)) invalidCollection(key);
      }
    }
    if (Array.isArray(db.sessions)) {
      for (const session of db.sessions) {
        if (!isRecord(session) || !isId(session.tokenHash)
          || !isId(session.userId)
          || !Number.isFinite(session.expiresAt)) invalidCollection('sessions');
      }
    }
    if (Array.isArray(db.celebrations)) {
      for (const event of db.celebrations) {
        if (!isRecord(event)
          || !(Number.isFinite(event.id) || isId(event.id))) {
          invalidCollection('celebrations');
        }
      }
    }
    for (const lead of db.leads || []) {
      if (!isIdOrNull(lead.sellerId)
        || (lead.spouse !== null && lead.spouse !== undefined
          && !isRecord(lead.spouse))) invalidCollection('leads');
    }
    for (const sale of db.sales || []) {
      if (!isIdOrNull(sale.leadId) || !isIdOrNull(sale.sellerId)
        || (sale.status !== undefined && typeof sale.status !== 'string')
        || (sale.review !== null && sale.review !== undefined
          && !isRecord(sale.review))
        || (sale.assembly !== null && sale.assembly !== undefined
          && !isRecord(sale.assembly))) invalidCollection('sales');
    }
    for (const doc of db.documents || []) {
      if (!isId(doc.leadId) || !isId(doc.category)
        || !isId(doc.storedName)) invalidCollection('documents');
    }
    for (const commission of db.commissions || []) {
      if (!isIdOrNull(commission.saleId) || !isIdOrNull(commission.sellerId)) {
        invalidCollection('commissions');
      }
      if (commission.installments !== undefined) {
        if (!Array.isArray(commission.installments)
          || commission.installments.some((inst) => !isRecord(inst)
            || (inst.status !== undefined && typeof inst.status !== 'string'))) {
          invalidCollection('commissions');
        }
      }
    }
    for (const payment of db.payrollPayments || []) {
      if (!isId(payment.sellerId) || !isMonthStr(payment.month)) {
        invalidCollection('payrollPayments');
      }
    }
    for (const entry of [...(db.publications || []),
      ...(db.publicationPauses || [])]) {
      if (!isId(entry.sellerId) || !isDateStr(entry.date)) {
        invalidCollection('publications');
      }
    }
    for (const seller of db.sellers || []) {
      if (seller.inactivePeriods !== undefined
        && (!Array.isArray(seller.inactivePeriods)
          || seller.inactivePeriods.some((period) => !isRecord(period)
            || !isDateStr(period.from)
            || (period.to !== null && period.to !== undefined
              && !isDateStr(period.to))))) invalidCollection('sellers');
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
/* Poda do mapa de tentativas da trava: janela vencida sai; teto de
 * chaves p/ rotação de IP não crescer a memória sem fim. */
function pruneAccessAttempts(now = Date.now()) {
  for (const [key, rec] of accessAttempts) {
    if (!rec || now - rec.firstAt >= 10 * 60 * 1000) accessAttempts.delete(key);
  }
  while (accessAttempts.size > 10000) {
    const oldest = accessAttempts.keys().next().value;
    accessAttempts.delete(oldest);
  }
}
/* Retorna true se a requisição foi tratada pela trava.
 * GET/HEAD /health sem código responde só {ok:true} (503 {ok:false}
 * com o banco bloqueado): monitoramento externo confere se o CRM
 * está de pé sem código e sem vazar dado nenhum — nem nome do app,
 * nem manutenção detalhada. Com o cookie, /health segue o normal.
 * Toda resposta da trava leva os mesmos headers de segurança do
 * resto do CRM. O limite de tentativas usa clientIp(req): atrás de
 * proxy confiável (CRM_TRUST_PROXY=1) cada cliente tem seu limite,
 * em vez de todo mundo dividir o IP do proxy. */
async function accessGate(req, res, pathname) {
  if (!ACCESS_CODE || accessCookieOk(req)) return false;
  if (req.method === 'GET' && pathname === '/logo-ss-empreendimentos.png') return false;
  const secureHeaders = securityHeaders(req);
  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/health') {
    res.writeHead(dbBlocked ? 503 : 200, {
      ...secureHeaders,
      'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store',
    });
    res.end(req.method === 'HEAD' ? undefined
      : JSON.stringify({ ok: !dbBlocked }));
    return true;
  }
  const ip = clientIp(req);
  if (pathname === '/access-code' && req.method === 'POST') {
    pruneAccessAttempts();
    const rec = accessAttempts.get(ip);
    if (rec && rec.count >= 8 && Date.now() - rec.firstAt < 10 * 60 * 1000) {
      res.writeHead(429, { ...secureHeaders,
        'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(accessGateHtml(true)); return true;
    }
    const raw = await readSmallBody(req);
    let candidate = '';
    try { candidate = JSON.parse(raw).code || ''; } catch { candidate = new URLSearchParams(raw).get('code') || ''; }
    if (accessCodeOk(candidate)) {
      accessAttempts.delete(ip);
      /* Secure nas mesmas condições do cookie de sessão. */
      const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
      const secure = (proto === 'https' || process.env.CRM_COOKIE_SECURE === '1')
        ? '; Secure' : '';
      res.writeHead(303, { ...secureHeaders, Location: '/', 'Cache-Control': 'no-store',
        'Set-Cookie': `${ACCESS_COOKIE}=${accessCookieValue()}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${ACCESS_MAX_AGE}${secure}` });
      res.end(); return true;
    }
    if (!rec || Date.now() - rec.firstAt > 10 * 60 * 1000) accessAttempts.set(ip, { count: 1, firstAt: Date.now() });
    else rec.count++;
    pruneAccessAttempts();
    res.writeHead(401, { ...secureHeaders,
      'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(accessGateHtml(true)); return true;
  }
  if (pathname.startsWith('/api/')) {
    res.writeHead(401, { ...secureHeaders,
      'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify({ error: 'Digite o código de acesso da empresa para entrar.', accessCodeRequired: true }));
    return true;
  }
  res.writeHead(200, { ...secureHeaders,
    'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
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
  /* Fileira do teclado em qualquer trecho da senha normalizada:
   * 6+ caracteres seguidos de uma fileira (qwertyuiop12,
   * asdfghjkl123, zxcvbnm123, poiuytrewq...) é senha fraca, mesmo
   * com prefixo/sufixo. Fileiras incluem a de números dos dois
   * lados (1234567890 e 0123456789) e as letras com os números
   * colados no fim, como a pessoa digita descendo o teclado. */
  const rows = ['qwertyuiop1234567890', 'asdfghjkl1234567890',
    'zxcvbnm1234567890', '1234567890', '0123456789'];
  const keyboardRun = (text) => {
    for (let i = 0; i + 6 <= text.length; i += 1) {
      const chunk = text.slice(i, i + 6);
      if (rows.some((row) => row.includes(chunk)
        || [...row].reverse().join('').includes(chunk))) return true;
    }
    return false;
  };
  return keyboardRun(normalized);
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
    email: capStr(raw.email, 254, 'E-mail do cônjuge').toLowerCase(), cpf: cpfField(raw.cpf, 'CPF do cônjuge'),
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

/* Quem indicou: vendedor só vincula cliente visível a ele (os
 * próprios); gestor e administrativo vinculam qualquer um. Cliente
 * invisível responde igual a inexistente e o nome dele nunca é
 * preenchido — vincular não pode virar sondagem da carteira alheia.
 * Vínculo que já existia (ex.: gestor ligou) não é vinculação nova:
 * editar o registro reenviando o mesmo id continua liberado. */
const referrerVisibleTo = (user, referrer) => !user || !isVendedor(user)
  || (!!user.sellerId && !!referrer && referrer.sellerId === user.sellerId);
function findReferrerForLink(user, referredByLeadId, { isNewLink = true } = {}) {
  const referrer = db.leads.find((x) => x.id === referredByLeadId);
  if (!referrer || (isNewLink && !referrerVisibleTo(user, referrer))) {
    throw bad('Cliente que indicou não encontrado. Confira o cadastro de quem indicou.');
  }
  return referrer;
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
  set('cpf', body.cpf !== undefined ? cpfField(body.cpf) : undefined);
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
  const previousReferredByLeadId = lead.referredByLeadId || null;
  set('referredByName', body.referredByName !== undefined
    ? capStr(body.referredByName, 160, 'Indicado por') : undefined);
  set('referredByLeadId', body.referredByLeadId !== undefined
    ? (str(body.referredByLeadId) || null) : undefined);
  if (lead.referredByLeadId) {
    if (lead.id && lead.referredByLeadId === lead.id) {
      throw bad('O cliente não pode ser indicado por ele mesmo. Confira quem indicou.');
    }
    const referrer = findReferrerForLink(user, lead.referredByLeadId, {
      isNewLink: body.referredByLeadId !== undefined
        && lead.referredByLeadId !== previousReferredByLeadId,
    });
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
function applySaleFields(sale, body, lead, user) {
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
  /* Origem/indicação é fotografia do fechamento: só herda do lead
   * na criação ou em venda antiga sem fotografia. Edição/ficha sem
   * campos de origem preserva a fotografia — mudar o cadastro do
   * cliente depois não reescreve a origem da venda já fechada.
   * Correção explícita (source/indicado por no corpo) vale e, em
   * venda aprovada, conta como mudança crítica na rota (reabre a
   * conferência). Vínculo novo de quem indicou respeita a
   * visibilidade do vendedor, igual ao lead. */
  const hasOriginFields = body.source !== undefined
    || body.referredByName !== undefined
    || body.referredByLeadId !== undefined;
  const hasPhoto = SOURCES.includes(sale.source);
  if (!hasOriginFields) {
    if (!hasPhoto) Object.assign(sale, referralOfLead(lead));
  } else {
    const previousReferredByLeadId = sale.referredByLeadId || null;
    sale.source = body.source !== undefined
      ? enumOr(body.source, SOURCES, referralOfLead(lead).source, 'Captação')
      : (hasPhoto ? sale.source : referralOfLead(lead).source);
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
      const referrer = findReferrerForLink(user, sale.referredByLeadId, {
        isNewLink: body.referredByLeadId !== undefined
          && sale.referredByLeadId !== previousReferredByLeadId,
      });
      if (!str(sale.referredByName)) sale.referredByName = referrer.name;
    }
    if (sale.source !== 'indicacao') {
      sale.referredByName = '';
      sale.referredByLeadId = null;
    }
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
    applyCommissionAbatement(commission);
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
  /* Recebida congela igual a paga: dinheiro que já entrou da
   * administradora não muda de valor ao reescalar — só as
   * previstas absorvem a diferença do novo total. */
  const frozen = list.filter((i) => i.status === 'paga' || i.status === 'recebida');
  const flexible = list.filter((i) => i.status === 'prevista');
  const frozenAmount = frozen.reduce((t, i) => t + (Number(i.amount) || 0), 0);
  const frozenSeller = frozen.reduce((t, i) => t + (Number(i.sellerAmount) || 0), 0);
  const targetSeller = newSellerTotal !== undefined ? newSellerTotal
    : sellerAmountFor(newTotal, commission.sellerId);
  const flexBase = flexible.reduce((t, i) => t + (Number(i.amount) || 0), 0);
  const flexSellerBase = flexible.reduce((t, i) => t + (Number(i.sellerAmount) || 0), 0);
  flexible.forEach((inst, idx) => {
    inst.abatedGrossAmount = 0;
    inst.abatedSellerAmount = 0;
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
  /* Imposto do ajuste manual: distribuído só nas previstas
     (recebida/paga mantém bruta, imposto e líquida da época). */
  if (flexible.length) {
    const flexibleGross = flexible.reduce((t, i) => t + (Number(i.amount) || 0), 0);
    const targetTax = taxForAmount(flexibleGross, commission.taxPercent) || 0;
    flexible.forEach((inst, idx) => {
      inst.grossAmount = inst.amount;
      inst.taxPercent = commission.taxPercent;
      inst.taxAmount = idx === flexible.length - 1
        ? round2(targetTax
          - flexible.slice(0, -1).reduce((t, i) => t + (Number(i.taxAmount) || 0), 0))
        : taxForAmount(inst.amount, commission.taxPercent);
      inst.netAmount = round2(inst.amount - inst.taxAmount);
    });
  }
  return syncCommissionFromInstallments(commission);
}
/* Abatimento de reaprovação: venda aprovada de novo depois de a
 * comissão anterior ser cancelada não paga duas vezes. O que a
 * administradora já pagou (parcelas recebida/paga da cancelada)
 * abate a bruta da comissão nova; a parte do vendedor nessas
 * parcelas (já paga ou recebida histórica ainda a pagar na folha)
 * abate o valor do vendedor na nova — somando paga + histórica a
 * pagar + nova, o vendedor recebe o total uma vez só. A redução cai
 * nas primeiras parcelas previstas (FIFO), fica gravada por
 * parcela (abatedGrossAmount/abatedSellerAmount) e no cabeçalho
 * (abatedGrossAmount/abatedSellerAmount/abatedFromCommissionIds),
 * e é reaplicada igual a cada recálculo de grade — prevista nasce
 * fresca do cronograma, então não abate duas vezes. Ajuste manual
 * do gestor supersede: total manual é o total final, sem abatimento
 * por cima. */
function applyCommissionAbatement(commission) {
  const grossTarget = Math.max(0, Number(commission.abatedGrossAmount) || 0);
  const sellerTarget = Math.max(0, Number(commission.abatedSellerAmount) || 0);
  let grossLeft = grossTarget;
  let sellerLeft = sellerTarget;
  for (const inst of commission.installments || []) {
    inst.abatedGrossAmount = 0;
    inst.abatedSellerAmount = 0;
    if (inst.status !== 'prevista') continue;
    if (grossLeft > 0 && Number(inst.amount) > 0) {
      const cut = Math.min(grossLeft, Number(inst.amount));
      inst.amount = round2(inst.amount - cut);
      inst.grossAmount = inst.amount;
      inst.taxAmount = taxForAmount(inst.amount, inst.taxPercent);
      inst.netAmount = round2(inst.amount - (inst.taxAmount || 0));
      inst.abatedGrossAmount = round2(cut);
      grossLeft = round2(grossLeft - cut);
    }
    if (sellerLeft > 0 && Number(inst.sellerAmount) > 0) {
      const cut = Math.min(sellerLeft, Number(inst.sellerAmount));
      inst.sellerAmount = round2(inst.sellerAmount - cut);
      inst.abatedSellerAmount = round2(cut);
      sellerLeft = round2(sellerLeft - cut);
    }
  }
  return commission;
}
function priorCancelledAbatement(sale) {
  let gross = 0;
  let seller = 0;
  const fromCommissionIds = [];
  for (const c of db.commissions || []) {
    if (c.saleId !== sale.id || c.status !== 'cancelada') continue;
    withSellerShare(c);
    let contributed = false;
    const installments = Array.isArray(c.installments) ? c.installments : [];
    if (!installments.length) {
      /* Cancelada antiga sem parcelas: vale o cabeçalho. */
      if ((c.receivedAt || c.paidAt) && Number(c.amount) > 0) {
        gross += Number(c.amount);
        contributed = true;
      }
      if ((c.receivedAt || c.paidAt) && c.sellerId === sale.sellerId
        && Number(c.sellerAmount) > 0) seller += Number(c.sellerAmount);
    }
    for (const inst of installments) {
      if (inst.status === 'recebida' || inst.status === 'paga') {
        gross += Number(inst.amount) || 0;
        contributed = true;
      }
      if ((inst.status === 'recebida' || inst.status === 'paga')
        && c.sellerId === sale.sellerId) {
        seller += Number(inst.sellerAmount) || 0;
      }
    }
    if (contributed) fromCommissionIds.push(c.id);
  }
  return {
    abatedGrossAmount: round2(gross),
    abatedSellerAmount: round2(seller),
    abatedFromCommissionIds: fromCommissionIds,
  };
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
    ...priorCancelledAbatement(sale),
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
      /* Só prevista cancela: recebida/paga é dinheiro que já se
       * moveu e continua histórica em borderô/folha/caixa. */
      if (inst.status === 'prevista') inst.status = 'cancelada';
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
  for (const commission of db.commissions || []) {
    /* Legado: cancelamento antigo marcava recebida como cancelada.
     * Com receivedAt gravado, ela volta a recebida (histórica);
     * com paidAt, paga. Prevista cancelada continua cancelada. */
    if (commission.status === 'cancelada') {
      for (const inst of commission.installments || []) {
        if (inst.status === 'cancelada' && inst.receivedAt) {
          inst.status = inst.paidAt ? 'paga' : 'recebida';
        }
      }
    }
    withSellerShare(commission);
  }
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
/* Período desligado não acumula dívida de publicações: pausa
 * automática do dia seguinte ao desligamento até a véspera da
 * reativação (o dia do desligamento e o da volta contam, a pessoa
 * estava/voltou a estar na empresa). O histórico fica em
 * seller.inactivePeriods [{from,to}] (to exclusivo, null = ainda
 * desligado); deactivatedAt sozinho não bastava porque ele é
 * limpo ao reativar. Base antiga com vendedor desligado e só
 * deactivatedAt ganha o período aberto na leitura, sem migração;
 * período já encerrado antes desta correção não tem como ser
 * reconstruído e não é inventado. */
function sellerInactivePeriods(seller) {
  const periods = (Array.isArray(seller.inactivePeriods)
    ? seller.inactivePeriods : [])
    .filter((period) => period && isDateStr(period.from)
      && (period.to === null || period.to === undefined || isDateStr(period.to)))
    .map((period) => ({ from: period.from, to: period.to || null }));
  if (seller.active === false && seller.deactivatedAt
    && !periods.some((period) => !period.to)) {
    const deactivatedDate = dateInSP(seller.deactivatedAt);
    if (isDateStr(deactivatedDate)) {
      periods.push({ from: addDays(deactivatedDate, 1), to: null });
    }
  }
  return periods;
}
const isSellerInactiveOn = (seller, date) => sellerInactivePeriods(seller)
  .some((period) => date >= period.from && (!period.to || date < period.to));
function openSellerInactivePeriod(seller) {
  if (!Array.isArray(seller.inactivePeriods)) seller.inactivePeriods = [];
  if (seller.inactivePeriods.some((period) => period && !period.to)) return;
  const deactivatedDate = dateInSP(seller.deactivatedAt) || todaySP();
  seller.inactivePeriods.push({ from: addDays(deactivatedDate, 1), to: null });
}
function closeSellerInactivePeriod(seller) {
  if (!Array.isArray(seller.inactivePeriods)) seller.inactivePeriods = [];
  const today = todaySP();
  const open = seller.inactivePeriods.find((period) => period && !period.to);
  if (open) { open.to = today; return; }
  const deactivatedDate = dateInSP(seller.deactivatedAt);
  if (isDateStr(deactivatedDate)) {
    const from = addDays(deactivatedDate, 1);
    if (from < today) seller.inactivePeriods.push({ from, to: today });
  }
}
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
    const inactive = isSellerInactiveOn(seller, date);
    const base = workday && !pause && !inactive ? PUBLICATION_DAILY_GOAL : 0;
    const goal = balance + base;
    const done = entry ? Math.max(0, Math.round(numOr(entry.total, 0))) : 0;
    const balanceAfter = Math.max(0, goal - done);
    rows.push({
      date, workday, paused: !!pause, inactive,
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
  /* Meta de cada dia consultável pelo formulário (últimos 367
   * dias, o alcance do lançamento atrasado): goalsByDate[date] é a
   * meta daquele dia (saldo anterior + 50, ou só o saldo em fim de
   * semana/pausa/desligamento) — sem isso o formulário de data
   * antiga mostrava 50 mesmo com saldo acumulado. history segue
   * curto (21 dias) p/ a tela; goalsByDate é só número por data. */
  const goalsByDate = {};
  const goalsFrom = addDays(today, -366);
  for (const row of ledger) {
    if (row.date >= goalsFrom) goalsByDate[row.date] = row.goal;
  }
  return {
    sellerId: seller.id, name: seller.name, teamId: seller.teamId || null,
    active: seller.active !== false,
    startDate: publicationStartDate(seller),
    goalsByDate,
    todayGoal: todayRow.goal, todayBase: todayRow.base,
    todayDone: todayRow.done, todayLaunched: todayRow.launched,
    todayPaused: todayRow.paused, todayWorkday: todayRow.workday,
    todayInactive: !!todayRow.inactive,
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
    /* Mesmo indicador escrito de jeitos diferentes soma junto: nome
       normalizado (espaços, acentos e caixa fora). O vínculo
       referredByLeadId manda na chave; venda só com nome casa com o
       cadastro de mesmo nome normalizado quando ele é único no
       escopo de quem olha, e o leadId vem preenchido. */
    const normalizeReferrerName = (value) => str(value)
      .normalize('NFD').replace(/[\u0300-\u036f]/g, '')
      .replace(/\s+/g, ' ').trim().toLocaleLowerCase('pt-BR');
    const leadIdByNormalizedName = new Map();
    const ambiguousNames = new Set();
    for (const lead of db.leads) {
      if (!inScope(lead.sellerId)) continue;
      const key = normalizeReferrerName(lead.name);
      if (!key) continue;
      if (leadIdByNormalizedName.has(key)
        && leadIdByNormalizedName.get(key) !== lead.id) ambiguousNames.add(key);
      else leadIdByNormalizedName.set(key, lead.id);
    }
    for (const key of ambiguousNames) leadIdByNormalizedName.delete(key);
    for (const sale of referralSales) {
      const ref = referralOfSale(sale, leadByIdMap);
      const row = bySellerMap.get(sale.sellerId)
        || { count: 0, total: 0 };
      row.count += 1;
      row.total += numOr(sale.value, 0);
      bySellerMap.set(sale.sellerId, row);
      const typedName = str(ref.referredByName).replace(/\s+/g, ' ');
      const leadId = ref.referredByLeadId
        || (typedName
          ? leadIdByNormalizedName.get(normalizeReferrerName(typedName)) || null
          : null);
      const linkedLead = leadId ? leadByIdMap.get(leadId) : null;
      const referrerName = (linkedLead && linkedLead.name)
        || typedName || 'Indicação sem nome registrado';
      const key = leadId ? `lead:${leadId}`
        : `name:${normalizeReferrerName(referrerName)}`;
      const who = referrerMap.get(key)
        || { name: referrerName, leadId: leadId || null, count: 0, total: 0 };
      if (!who.leadId && leadId) who.leadId = leadId;
      if (linkedLead && linkedLead.name) who.name = linkedLead.name;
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
  /* Chave global adicional, com limite folgado (50 falhas na janela):
   * rodar o X-Forwarded-For/IP não fura o limite do token, e o uso
   * legítimo (primeiro acesso é uma vez só, com poucos erros de
   * digitação) nunca encosta nele. O limite por IP continua valendo
   * em paralelo. */
  const setupGlobalKey = 'setup-token|global';
  const SETUP_GLOBAL_MAX_FAILURES = 50;
  if (setupTokenRequired()) {
    if (recentLoginFailures(setupKey).length >= LOGIN_MAX_FAILURES
      || recentLoginFailures(setupGlobalKey).length >= SETUP_GLOBAL_MAX_FAILURES) {
      audit('setup.failure', null, { reason: 'rate_limited' });
      throw new HttpError(429,
        'Muitas tentativas de primeiro acesso. Aguarde alguns minutos e tente novamente.');
    }
    if (!setupTokenOk(body.setupToken)) {
      for (const key of [setupKey, setupGlobalKey]) {
        const list = recentLoginFailures(key);
        list.push(Date.now());
        loginFailures.set(key, list);
      }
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
  loginFailures.delete(setupGlobalKey);
  audit('setup.success', user, { email: user.email });
  return { status: 201, body: { user: publicUser(user) } };
});
// Rate limit em memória (janela deslizante). Por padrão a chave usa o
// endereço real da conexão (socket), NUNCA o X-Forwarded-For: esse
// cabeçalho é forjável pelo cliente e trocá-lo a cada tentativa furava
// o limite. Atrás de proxy conhecido, CRM_TRUST_PROXY=1 faz valer o
// último IP do X-Forwarded-For (o que o proxy anexa; os anteriores
// o cliente pode forjar). O login limita por conta (e-mail)
// E por e-mail+IP: rodar IP não contorna, e o limite da conta vale
// mesmo com IP compartilhado atrás de proxy.
const loginFailures = new Map();
const dummyPassword = hashPassword(crypto.randomBytes(24).toString('hex'));
function clientIp(req) {
  if (TRUST_PROXY) {
    const parts = str(req.headers['x-forwarded-for'])
      .split(',').map((part) => part.trim()).filter(Boolean);
    const forwarded = parts[parts.length - 1];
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
     tempo. Chave por usuário E por usuário+IP, como o login por
     conta: rodar o IP/X-Forwarded-For não fura o limite. */
  const keys = [`change-password|usuario|${user.id}`,
    rateLimitKey(req, `change-password|${user.id}`)];
  if (keys.some((key) => recentLoginFailures(key).length >= LOGIN_MAX_FAILURES)) {
    throw new HttpError(429,
      'Muitas tentativas de trocar a senha. Aguarde alguns minutos e tente novamente.');
  }
  if (!verifyPassword(typeof body.current === 'string' ? body.current : '', user)) {
    for (const key of keys) {
      const list = recentLoginFailures(key);
      list.push(Date.now());
      loginFailures.set(key, list);
    }
    throw new HttpError(401, 'Senha atual incorreta.');
  }
  for (const key of keys) loginFailures.delete(key);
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
  if (nextSale) applySaleFields(nextSale, salePatch, nextLead, user);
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
  const saleChange = nextSale ? changed(beforeSale, nextSale,
    [...FICHA_SALE_KEYS, 'source', 'referredByName', 'referredByLeadId']) : false;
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
  /* Auditoria do envio/substituição: só ids, categoria e se
   * substituiu/reabriu conferência — sem conteúdo, nome de arquivo
   * nem CPF. */
  audit('document.uploaded', user, {
    documentId: doc.id, leadId: lead.id, category,
    replaced: !!previous, reopenedReview,
  });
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
  applySaleFields(sale, body, lead, user);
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
    sale.installmentOriginal, sale.installmentReduced,
    sale.source || null, sale.referredByName || '', sale.referredByLeadId || null]);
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
  applySaleFields(sale, body, lead, user);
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
    sale.installmentReduced,
    sale.source || null, sale.referredByName || '', sale.referredByLeadId || null]);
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
    applySaleFields(sale, body, lead, user);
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
      ? `Faltaram ${missing}. Sua meta ${nextDate === addDays(today, 1) ? 'de amanhã' : 'do próximo dia útil'} é ${nextGoal}.`
      : `Meta batida! Sua meta ${nextDate === addDays(today, 1) ? 'de amanhã' : 'do próximo dia útil'} é ${nextGoal}.`)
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
    active: true, deactivatedAt: null, inactivePeriods: [], createdAt: nowIso(),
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
    if (!seller.active && wasActive) {
      seller.deactivatedAt = nowIso();
      openSellerInactivePeriod(seller);
    }
    if (seller.active && !wasActive) closeSellerInactivePeriod(seller);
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
    if (seller.active !== false) {
      seller.deactivatedAt = nowIso();
      openSellerInactivePeriod(seller);
    }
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
  /* Cancelada com parcela recebida histórica: o dinheiro entrou da
   * administradora e o vendedor ainda pode receber a parte dele.
   * Sem recebida, cancelada não paga nada. */
  if (commission.status === 'cancelada'
    && !(commission.installments || []).some((i) => i.status === 'recebida')) {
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
    /* Parcela recebida/paga de comissão cancelada: histórica —
     * dinheiro que já se moveu, visível em borderô/folha/caixa,
     * fora do checklist de envio p/ a administradora. */
    historical: c.status === 'cancelada',
    cancelledCommission: c.status === 'cancelada',
    commissionStatus: c.status,
    cancelReason: c.cancelReason || '',
    abatedGrossAmount: Number(inst.abatedGrossAmount) || 0,
    abatedSellerAmount: Number(inst.abatedSellerAmount) || 0,
    commissionAbatedGrossAmount: Number(c.abatedGrossAmount) || 0,
    commissionAbatedSellerAmount: Number(c.abatedSellerAmount) || 0,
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
    if (!commissionMatchesBordero(c, f)) continue;
    withSellerShare(c);
    for (const inst of c.installments || []) {
      if (inst.status === 'cancelada') continue;
      /* Cancelada só entra com parcela recebida/paga (histórica);
       * prevista dela nunca volta ao borderô. */
      if (c.status === 'cancelada'
        && inst.status !== 'recebida' && inst.status !== 'paga') continue;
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
      r.anticipationReason || '', r.receivedAt || '', r.paidAt || '',
      r.historical ? 1 : 0, r.abatedGrossAmount || 0,
      r.abatedSellerAmount || 0]),
    semValor: semValor.map((c) => c.id).sort(),
  };
  return crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex');
}
function borderoChecklist(f, rows, semValor) {
  /* Históricas (recebida/paga de comissão cancelada) não vão p/ a
   * administradora de novo: fora das conferências de envio, com
   * alerta próprio p/ o gestor enxergar o que já se moveu. */
  const historicalRows = rows.filter((r) => r.historical);
  rows = rows.filter((r) => !r.historical);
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
    if (r.isAdjustment || r.manualAmount || r.abatedGrossAmount > 0) return false;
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
  if (historicalRows.length) {
    add('historico_cancelado', 'Parcelas históricas de comissão cancelada', false,
      `${historicalRows.length} parcela(s) já recebida(s)/paga(s) de comissão `
      + 'cancelada aparecem como histórico e não entram no envio para a '
      + 'administradora; na reaprovação, o já pago é abatido da comissão nova.',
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
      historicalCount: rows.filter((r) => r.historical).length,
      historicalAmount: sumRows(rows.filter((r) => r.historical), 'amount'),
      historicalNet: sumRows(rows.filter((r) => r.historical), 'netAmount'),
      historicalSellerAmount: sumRows(
        rows.filter((r) => r.historical), 'sellerAmount'),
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
  const historicalReceived = [];
  const previstas = [];
  for (const c of db.commissions || []) {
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
        && str(inst.receivedAt).slice(0, 7) === month) {
        received.push(row);
        if (c.status === 'cancelada') historicalReceived.push(row);
      }
      if (c.status !== 'cancelada' && inst.status === 'prevista'
        && str(inst.dueDate || inst.dueMonth).slice(0, 7) === month) previstas.push(row);
    }
  }
  const totalsOf = (rows) => ({
    count: rows.length,
    grossAmount: sumRows(rows, 'amount'),
    taxAmount: sumRows(rows, 'taxAmount'),
    netAmount: sumRows(rows, 'netAmount'),
  });
  return {
    month, received: totalsOf(received),
    historicalReceived: totalsOf(historicalReceived),
    previstas: totalsOf(previstas),
  };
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
  /* Entra na folha quem estava ativo em algum dia do mês: desligado
   * no meio/depois do mês continua na folha do mês trabalhado, e
   * quem entrou depois do mês não ganha salário retroativo. Mês de
   * criação e de desligamento no fuso America/Sao_Paulo (createdAt
   * em UTC viraria o mês no dia 1º de madrugada). Venda aprovada no
   * mês ou baixa já feita mantêm a pessoa na folha de qualquer
   * jeito (premiação/baixa é dela). */
  const monthStart = `${month}-01`;
  const monthEnd = addDays(`${shiftMonth(month, 1)}-01`, -1);
  const activeOnDate = (seller, date) => {
    const createdDate = dateInSP(seller.createdAt);
    if (createdDate && date < createdDate) return false;
    if (isSellerInactiveOn(seller, date)) return false;
    /* Desligado sem deactivatedAt nem histórico (base muito antiga):
     * não dá p/ saber quando saiu — só venda/baixa o mantém. */
    if (seller.active === false && !seller.deactivatedAt
      && !(Array.isArray(seller.inactivePeriods)
        && seller.inactivePeriods.length)) return false;
    return true;
  };
  const sellerIds = new Set([
    ...(db.sellers || []).filter((seller) => {
      if (soldInMonth.has(seller.id) || paymentBySeller.has(seller.id)) return true;
      for (let date = monthStart; date <= monthEnd; date = addDays(date, 1)) {
        if (activeOnDate(seller, date)) return true;
      }
      return false;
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
      /* Fotografia da baixa p/ o recibo fechar com o total pago
       * mesmo se o cálculo atual mudar depois (auditoria 2026-12-19). */
      payment: payment ? {
        amount: round2(payment.amount),
        awards: Array.isArray(payment.awards) ? payment.awards : [],
        linearBonus: payment.linearBonus || null,
        awardTotal: payment.awardTotal != null ? payment.awardTotal : null,
        linearBonusAmount: payment.linearBonusAmount != null
          ? payment.linearBonusAmount : null,
      } : null,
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
      historicoCount: all.filter((r) => r.historical).length,
      historicoAPagar: sumRows(aPagar.filter((r) => r.historical), 'sellerAmount'),
      historicoPagas: sumRows(pagas.filter((r) => r.historical), 'sellerAmount'),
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
  // Compressão ASSÍNCRONA: no servidor de 1 GB, comprimir síncrono
  // travava o processo inteiro (todas as telas) a cada resposta grande.
  const finish = (finalBody) => {
    headers['Content-Length'] = finalBody.length;
    res.writeHead(status, headers);
    res.end(req && req.method === 'HEAD' ? undefined : finalBody);
  };
  if (body.length > 1024 && acceptsBrotli(req)) {
    headers['Content-Encoding'] = 'br';
    zlib.brotliCompress(body, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 5 } },
      (err, out) => { if (err) delete headers['Content-Encoding']; finish(err ? body : out); });
    return;
  }
  if (body.length > 1024 && acceptsGzip(req)) {
    headers['Content-Encoding'] = 'gzip';
    zlib.gzip(body, { level: 6 }, (err, out) => { if (err) delete headers['Content-Encoding']; finish(err ? body : out); });
    return;
  }
  finish(body);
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
  '/wd174HQze+xjwAAAABJRU5ErkJggg==',
].join('');
// END LOGO_SS_EMPREENDIMENTOS_PNG_BASE64
// Banner otimizado 2026-12-19 (900px, qualidade 78): 51.781 -> 33124 bytes,
// exibido no máximo a ~660px com máscara escura; qualidade conferida.
// Embutido em base64 como a logo: publicação achatada só sobe texto UTF-8.
// BEGIN BANNER_PREDIO_JPG_BASE64
const BANNER_PREDIO_JPG_BASE64 = [
  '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',
  'rxCvFK8RZ1nWwqbeto3v/lrrMVnKzlZlmCzNV2LyLyLljlR1C8yu5eZeZeZeZc1ZZVSUclbNQ0cdFSrcKpfT6pbhVLcKpbhVLcKpbhVLcKpbhVL6fVr6fVL6',
  'fVr6fVrcKpfT6pfT6pfT6tbhVLcKpbhVL6fVL6fVrcKpbhVLcKpbhVLcKpbjVLcalbjVLcapbhVLcKpbjVLcapbhVLcKpbhVLcalbjUrcapbhVLcKpbhVLca',
  'lbhVLcKpbhVLcalbjUrcalbjUrcalbhVLcKpfT6pfT6pfTqtfT6tfT6pbjVLcalbhUrcKlfT6pfT6pfT6pfT6pfT6pfTqtfTqtfT6tfT6pfT6pfT6pbhVL6f',
  'VL6fVL6fVr6fVL6fVL6fVL6fVL6fVL6fVLcKpbhUrcalbnULc51uk63WdbrMt1mW6zLdplu0y3aZbtMt3mW7yrd5Vu0y3eZbvOvAqF4FSvAqk2mrHKn2LVSO',
  'p4YqeLD/xAAlEQACAQMDBQADAQAAAAAAAAAAARECECAhMDEDEkBBUCIyUWH/2gAIAQMBAT8B34IukQU0/wBs+okVdRsndm8iHkh49x3eBBBBBM8ChD6n8HVP',
  'iIeSH4yQqR1qng7p5JtPjPJFXipGi5KupIk2LpRyMnJbE76KvESO6DVlPSnkSVPBU9Cd2dpDyRVl27is2KmSmlIkkr43HUTZ2nGSSkqxkpKrTgtuLwSK9T02',
  'nUTpg8PWNBVjAirJbSWEklPBJJVxsSTb1g7TZ8Y0Fd9L0lW/F28E9L1cZtnq/q6Hg+MaCpZUj3kiIJyV3hJI7errggk94vi8GhQN5UjxjYSP1G81aScGK/q0',
  'HrB4esIKR5LCCNhInsG52Eyc1sRZkEEDxQ8YtG2kfqN+VGEWgiMYIIIvTqNEEEEYpGlI3lO29urZRGTOmhogggjBC/FSOqfCZGEXjdkWpBBBBVwdMaIIIGO9',
  'KKn8mlEEXr4Olk7Ib0+VReCDqcHTydqRv5VFpIt1OCgk7sH82mnQ7SNSNLVsoYxWSIH81cWVq2MpHZsQ0P5tNTR3MpZ/pW5Y36KWVWS7hQkVVfOV3W+MaIGy',
  'fsIenBP10QoHTp89bMk/b//EACYRAAICAQQCAgIDAQAAAAAAAAABAhEQAyAhMRIwQVBAUQQTMiL/2gAIAQIBAT8B336LLLLGxzonrN4hoSkaf8aMexRor21l',
  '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',
  '7n//2Q==',
].join('');
// END BANNER_PREDIO_JPG_BASE64
const EMBEDDED_STATIC_FILES = {
  'logo-ss-empreendimentos.png': Buffer.from(LOGO_SS_EMPREENDIMENTOS_PNG_BASE64, 'base64'),
  'banner-predio.jpg': Buffer.from(BANNER_PREDIO_JPG_BASE64, 'base64'),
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
/* Minificação conservadora no boot (servidor de 1 GB, abertura leve):
 * remove só comentários e linhas em branco de app.js/styles.css, sem
 * tocar em strings, templates, regex ou espaçamento significativo.
 * O fonte em public/ continua comentado e legível; o que muda é só o
 * que o navegador baixa/parseia. Se o JS minificado não parsear,
 * serve o original (fallback) — nunca quebra a abertura. */
const vm = require('node:vm');
function stripJsComments(src) {
  let out = '';
  let i = 0;
  const n = src.length;
  // Pilha de contextos: 'code', 'template'; template guarda profundidade de ${}.
  const stack = [{ type: 'code', braces: 0 }];
  let lastSig = ''; // último caractere significativo em código
  let lastWord = '';
  const regexAllowedAfter = (ch, word) => {
    if (!ch) return true;
    if ('(,=:[!&|?{};+-*%<>^~'.includes(ch)) return true;
    return ['return', 'typeof', 'case', 'delete', 'void', 'in', 'of', 'instanceof', 'new', 'throw', 'else', 'do'].includes(word);
  };
  while (i < n) {
    const ctx = stack[stack.length - 1];
    const c = src[i];
    const c2 = src[i + 1] || '';
    if (ctx.type === 'template') {
      if (c === '\\') { out += c + c2; i += 2; continue; }
      if (c === '`') { out += c; i += 1; stack.pop(); lastSig = '`'; lastWord = ''; continue; }
      if (c === '$' && c2 === '{') { out += '${'; i += 2; stack.push({ type: 'code', braces: 0, fromTemplate: true }); lastSig = '{'; lastWord = ''; continue; }
      out += c; i += 1; continue;
    }
    // código
    if (c === '/' && c2 === '/') {
      while (i < n && src[i] !== '\n') i += 1;
      continue;
    }
    if (c === '/' && c2 === '*') {
      i += 2;
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) i += 1;
      i += 2;
      out += ' ';
      continue;
    }
    if (c === '"' || c === "'") {
      out += c; i += 1;
      while (i < n) {
        out += src[i];
        if (src[i] === '\\') { out += src[i + 1] || ''; i += 2; continue; }
        if (src[i] === c) { i += 1; break; }
        i += 1;
      }
      lastSig = c; lastWord = '';
      continue;
    }
    if (c === '`') { out += c; i += 1; stack.push({ type: 'template' }); continue; }
    if (c === '/' && regexAllowedAfter(lastSig, lastWord)) {
      // regex literal: copia até a barra final fora de classe [...]
      out += c; i += 1;
      let inClass = false;
      while (i < n) {
        const ch = src[i];
        out += ch; i += 1;
        if (ch === '\\') { out += src[i] || ''; i += 1; continue; }
        if (ch === '[') inClass = true;
        else if (ch === ']') inClass = false;
        else if (ch === '/' && !inClass) break;
        else if (ch === '\n') break; // não era regex; parse-check pega
      }
      while (i < n && /[a-z]/i.test(src[i])) { out += src[i]; i += 1; }
      lastSig = '/'; lastWord = '';
      continue;
    }
    if (c === '{') { ctx.braces += 1; out += c; i += 1; lastSig = c; lastWord = ''; continue; }
    if (c === '}') {
      out += c; i += 1;
      if (ctx.fromTemplate && ctx.braces === 0) stack.pop();
      else ctx.braces -= 1;
      lastSig = c; lastWord = '';
      continue;
    }
    out += c; i += 1;
    if (/[A-Za-z_$]/.test(c)) { lastWord += c; lastSig = c; }
    else if (/[0-9]/.test(c)) { lastSig = c; }
    else if (!/\s/.test(c)) { lastSig = c; lastWord = ''; }
  }
  return out.replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n');
}
function stripCssComments(src) {
  let out = '';
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === '/' && src[i + 1] === '*') {
      i += 2;
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) i += 1;
      i += 2;
      out += ' ';
      continue;
    }
    if (c === '"' || c === "'") {
      out += c; i += 1;
      while (i < n) {
        out += src[i];
        if (src[i] === '\\') { out += src[i + 1] || ''; i += 2; continue; }
        if (src[i] === c) { i += 1; break; }
        i += 1;
      }
      continue;
    }
    out += c; i += 1;
  }
  return out.replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n');
}
function minifyStatic(file, content) {
  try {
    const src = content.toString('utf8');
    if (file === 'app.js') {
      const min = stripJsComments(src);
      new vm.Script(min, { filename: 'app.js' }); // só parse, não executa
      return Buffer.from(min, 'utf8');
    }
    if (file === 'styles.css') return Buffer.from(stripCssComments(src), 'utf8');
  } catch { /* fallback: original */ }
  return content;
}
const staticAssets = new Map();
function loadStaticAssets() {
  const rawByFile = new Map();
  for (const spec of Object.values(STATIC_FILES)) {
    if (rawByFile.has(spec.file)) continue;
    let content = EMBEDDED_STATIC_FILES[spec.file] || null;
    if (!content) {
      try { content = fs.readFileSync(path.join(PUBLIC_DIR, spec.file)); } catch { content = null; }
    }
    if (content && (spec.file === 'app.js' || spec.file === 'styles.css')) content = minifyStatic(spec.file, content);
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
// Keep-alive longo: navegador/proxy reusam a conexão entre index, CSS,
// JS e API em vez de abrir TCP+TLS novos a cada arquivo (servidor fraco).
server.keepAliveTimeout = 65000;
server.headersTimeout = 66000;
server.listen(PORT, HOST, () => {
  console.log(`CRM SS Capital Prime ouvindo em http://${HOST}:${server.address().port} (dados em ${DATA_DIR})`);
});
