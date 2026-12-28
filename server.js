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
/* Integração ponto → CRM (relatório de fim de ciclo): segredo
 * compartilhado servidor→servidor — nunca no código, no banco, na
 * API nem no log de auditoria. Resolução, nesta ordem:
 * 1) SS_INTEGRATION_SECRET definida no ambiente (mesmo vazia ou
 *    curta) manda: vazia/curta = integração desligada (503), como
 *    sempre. É o caminho de servidores separados: mesmo valor nos
 *    dois ambientes.
 * 2) Variável AUSENTE e CRM_DATA_DIR explícito (oficial: CRM e ponto
 *    no mesmo servidor, dados em pastas irmãs): a chave vive no
 *    arquivo compartilhado irmão das pastas de dados
 *    (dirname(CRM_DATA_DIR)/ss-integration-secret), criado sozinho
 *    na primeira chamada com segredo aleatório forte e permissão
 *    0600; o outro serviço lê o mesmo arquivo. Sem passo manual.
 *    SS_INTEGRATION_SECRET_FILE, se definida, troca o caminho.
 * Falha ao criar/ler o arquivo = integração não configurada (503),
 * sem derrubar o servidor. O valor nunca é logado nem exposto. */
const CRM_DATA_DIR_EXPLICIT = !!process.env.CRM_DATA_DIR;
let ssIntegrationSecretCache = null;
function ssIntegrationSecretFile() {
  const override = typeof process.env.SS_INTEGRATION_SECRET_FILE === 'string'
    ? process.env.SS_INTEGRATION_SECRET_FILE.trim() : '';
  if (override) return path.resolve(override);
  if (!CRM_DATA_DIR_EXPLICIT) return null;
  return path.join(path.dirname(DATA_DIR), 'ss-integration-secret');
}
function readSsIntegrationSecretFile(file) {
  /* Retry curto: o outro serviço pode ter acabado de criar o arquivo
   * (existe, mas a escrita ainda não terminou). Arquivo inválido de
   * verdade nunca é sobrescrito — integração fica desligada. */
  for (let attempt = 0; attempt < 10; attempt++) {
    let value = '';
    try { value = fs.readFileSync(file, 'utf8').trim(); } catch { return ''; }
    if (value.length >= 32 && !/\s/.test(value)) return value;
    if (attempt < 9) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
  }
  return '';
}
function resolveSsIntegrationSecret() {
  if (typeof process.env.SS_INTEGRATION_SECRET === 'string') {
    return process.env.SS_INTEGRATION_SECRET.trim();
  }
  const file = ssIntegrationSecretFile();
  if (!file) return '';
  if (ssIntegrationSecretCache && ssIntegrationSecretCache.file === file) {
    return ssIntegrationSecretCache.value;
  }
  let value = readSsIntegrationSecretFile(file);
  if (!value) {
    let fd = null;
    try {
      fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
      fd = fs.openSync(file, 'wx', 0o600);
      value = crypto.randomBytes(32).toString('hex');
      fs.writeFileSync(fd, `${value}\n`);
      fs.fsyncSync(fd);
    } catch (err) {
      const createdHere = fd !== null;
      value = '';
      if (err && err.code === 'EEXIST') value = readSsIntegrationSecretFile(file);
      else if (createdHere) { try { fs.unlinkSync(file); } catch { /* fica p/ correção manual */ } }
    } finally {
      if (fd !== null) { try { fs.closeSync(fd); } catch { /* já fechado */ } }
    }
  }
  if (value) ssIntegrationSecretCache = { file, value };
  return value;
}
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
const SOURCES = ['tiktok', 'facebook', 'instagram', 'trafego_pago', 'captacao_propria', 'plantao_vendas', 'whatsapp', 'indicacao', 'site', 'evento'];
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
const daysBetween = (from, to) => Math.round(
  (Date.parse(`${to}T12:00:00Z`) - Date.parse(`${from}T12:00:00Z`)) / 86400000);
const isLeapYear = (year) => (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
/* Lembretes de relacionamento (pedido do Flavio, 2026-12-19):
 * aniversário do cliente pertinho (hoje até 7 dias) e Dia das
 * Mães/Pais. Quem nasceu em 29/02 é lembrado em 28/02 nos anos
 * não bissextos. Datas civis (AAAA-MM-DD) no fuso do CRM
 * (America/Sao_Paulo, mesmo horário de Belém). */
function birthdayOccurrence(birthDate, year) {
  if (!isDateStr(birthDate) || !Number.isInteger(year)) return null;
  const month = birthDate.slice(5, 7);
  let day = birthDate.slice(8, 10);
  if (month === '02' && day === '29' && !isLeapYear(year)) day = '28';
  return `${year}-${month}-${day}`;
}
function nextBirthday(birthDate, today) {
  if (!isDateStr(birthDate) || !isDateStr(today)) return null;
  const year = Number(today.slice(0, 4));
  let date = birthdayOccurrence(birthDate, year);
  if (date < today) date = birthdayOccurrence(birthDate, year + 1);
  return { date, year: Number(date.slice(0, 4)), daysUntil: daysBetween(today, date) };
}
function secondSunday(year, month) {
  const first = new Date(Date.UTC(year, month - 1, 1));
  const offset = (7 - first.getUTCDay()) % 7;
  return `${year}-${String(month).padStart(2, '0')}-${String(1 + offset + 7).padStart(2, '0')}`;
}
function commemorativeDates(year) {
  return [
    { key: 'dia_das_maes', label: 'Dia das Mães', date: secondSunday(year, 5) },
    { key: 'dia_dos_pais', label: 'Dia dos Pais', date: secondSunday(year, 8) },
  ];
}
const reminderWhenLabel = (daysUntil) => (daysUntil === 0 ? 'hoje'
  : daysUntil === 1 ? 'amanhã' : `em ${daysUntil} dias`);
/** Aniversariantes (hoje..+7) e datas comemorativas próximas de uma
 *  lista de leads JÁ filtrada pela permissão de quem olha. Cliente
 *  fechado perdido fica fora (relacionamento encerrado); fechado
 *  ganho e etapas abertas entram. */
function upcomingReminders(leads, today, sellerNameOf) {
  const birthdays = [];
  for (const lead of leads || []) {
    if (!lead || lead.stage === 'fechado_perdido' || !isDateStr(lead.birthDate)) continue;
    const next = nextBirthday(lead.birthDate, today);
    if (!next || next.daysUntil < 0 || next.daysUntil > 7) continue;
    const greeted = lead.birthdayGreetings
      && typeof lead.birthdayGreetings === 'object'
      ? lead.birthdayGreetings[String(next.year)] || null : null;
    birthdays.push({
      leadId: lead.id, name: lead.name, phone: lead.phone || '',
      sellerId: lead.sellerId || null,
      sellerName: sellerNameOf ? sellerNameOf(lead.sellerId) : '',
      birthDate: lead.birthDate, date: next.date, year: next.year,
      daysUntil: next.daysUntil, when: reminderWhenLabel(next.daysUntil),
      greeted: greeted ? {
        byUserId: greeted.byUserId || null, byName: greeted.byName || '',
        at: greeted.at || null,
      } : null,
    });
  }
  birthdays.sort((a, b) => a.daysUntil - b.daysUntil
    || String(a.name).localeCompare(String(b.name), 'pt-BR'));
  const year = Number(today.slice(0, 4));
  const commemorative = [...commemorativeDates(year), ...commemorativeDates(year + 1)]
    .map((item) => ({ ...item, daysUntil: daysBetween(today, item.date) }))
    .filter((item) => item.daysUntil >= 0 && item.daysUntil <= 7)
    .map((item) => ({ ...item, when: reminderWhenLabel(item.daysUntil) }))
    .sort((a, b) => a.daysUntil - b.daysUntil);
  return { today, birthdays, commemorative };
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
    publications: [], publicationPauses: [], publicationGoalChanges: [],
    celebrations: [], celebrationSeq: 0, rankNotifications: [],
    /* Comissões: grade ÚNICA por administradora + código 1–7 (vale para
     * imóvel, autos, pesados e demais segmentos), com cronograma de
     * parcelas de recebimento totalmente editável — cada representante
     * tem a sua comissão (3%, 5%...), nada travado em 4,50%. A grade da
     * Promove (4,50% sobre a carta total, confirmada pelo Flavio) vem
     * cadastrada como ponto de partida editável; outras administradoras
     * começam em branco. */
    commissions: [], commissionSettings: {}, payrollPayments: [], borderoChecks: [],
    /* Relatórios do ponto eletrônico (fim de ciclo), recebidos pela
     * integração servidor→servidor: um por ciclo (AAAA-MM), com o
     * CSV do contador guardado p/ download na aba Administrativo. */
    pontoReports: [],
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
      'publications', 'publicationPauses', 'rankNotifications', 'pontoReports']) {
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
      'publicationPauses', 'rankNotifications', 'pontoReports']) {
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
      'publications', 'publicationPauses', 'pontoReports']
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
/* PWA fora da trava (2026-12-19): manifest, service worker e ícones
 * precisam abrir sem o código p/ o aparelho conseguir instalar o CRM
 * na tela inicial (o navegador busca manifest/ícone sem cookie de
 * sessão). Não expõem dado nenhum — só nome, cor e símbolo da marca;
 * tela, /tv e API continuam atrás do código. */
const PWA_PUBLIC_PATHS = new Set([
  '/logo-ss-empreendimentos.png', '/manifest.webmanifest', '/sw.js',
  '/icon-192.png', '/icon-512.png', '/icon-maskable-512.png',
  '/apple-touch-icon.png',
]);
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
function accessGateHtml(error, nextPath) {
  return `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#0a1428">
<title>SS Capital Prime — Código de acesso</title>
<link rel="manifest" href="/manifest.webmanifest">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black">
<meta name="apple-mobile-web-app-title" content="CRM SS">
<link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png">
<link rel="icon" type="image/png" href="/icon-192.png">
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#061426;color:#fff;font-family:system-ui,sans-serif;padding:20px;box-sizing:border-box}
.card{width:min(380px,100%);text-align:center;background:#0d2138;border:1px solid #2d5a78;border-radius:20px;padding:32px 26px}
.logo{width:min(240px,70vw);margin:0 auto 10px;display:block}
h1{font-size:22px;margin:8px 0 4px}p{color:#cbe1f5;font-size:15px}
input{width:100%;box-sizing:border-box;padding:14px;font-size:17px;border-radius:12px;border:1px solid #2d5a78;background:#061426;color:#fff;text-align:center;margin:14px 0}
button{width:100%;padding:14px;font-size:17px;font-weight:700;border:0;border-radius:12px;background:#d4af37;color:#061426;cursor:pointer}
.erro{color:#ff9c9c;font-weight:600}</style></head><body>
<form class="card" method="POST" action="/access-code${nextPath === '/tv' ? '?next=/tv' : ''}">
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
  if ((req.method === 'GET' || req.method === 'HEAD') && PWA_PUBLIC_PATHS.has(pathname)) return false;
  /* Integração ponto → CRM: chamada servidor→servidor, sem cookie
   * do código de acesso — quem protege é o segredo de integração
   * conferido na própria rota. Só ESTA rota passa pela trava. */
  if (req.method === 'POST' && pathname === '/api/integracao/ponto-relatorio') return false;
  /* Endereço direto da TV (/tv) atrás da trava: depois do código
     certo, cai no /tv, não na raiz. Destino só da whitelist interna
     ('/' ou '/tv') — nunca URL externa vinda do pedido. */
  let gateNext = (pathname === '/tv' || pathname === '/tv/') ? '/tv' : '/';
  try {
    const asked = new URL(req.url, 'http://localhost').searchParams.get('next');
    if (asked === '/tv') gateNext = '/tv';
  } catch { /* mantém o destino pela rota */ }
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
      res.end(accessGateHtml(true, gateNext)); return true;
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
      res.writeHead(303, { ...secureHeaders, Location: gateNext, 'Cache-Control': 'no-store',
        'Set-Cookie': `${ACCESS_COOKIE}=${accessCookieValue()}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${ACCESS_MAX_AGE}${secure}` });
      res.end(); return true;
    }
    if (!rec || Date.now() - rec.firstAt > 10 * 60 * 1000) accessAttempts.set(ip, { count: 1, firstAt: Date.now() });
    else rec.count++;
    pruneAccessAttempts();
    res.writeHead(401, { ...secureHeaders,
      'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(accessGateHtml(true, gateNext)); return true;
  }
  if (pathname.startsWith('/api/')) {
    res.writeHead(401, { ...secureHeaders,
      'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify({ error: 'Digite o código de acesso da empresa para entrar.', accessCodeRequired: true }));
    return true;
  }
  res.writeHead(200, { ...secureHeaders,
    'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(accessGateHtml(false, gateNext)); return true;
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
/* Renda 4x (regra do Flavio, 2026-12-22): no fechamento ganho o
 * vendedor coloca a renda do cliente e a renda tem que ser 4x o
 * valor da parcela, com a ficha completa (RG, CPF e todos os dados).
 * A "parcela" da conta é a MAIOR entre parcela original e reduzida.
 * Sem renda trava para todos; abaixo de 4x trava vendedor e
 * administrativo — só o gestor finaliza como exceção registrada na
 * venda (quem/quando/renda/parcela/mínima) + auditoria, e a exceção
 * válida (mesma renda e mesma parcela) libera conferência/aprovação
 * depois. Mudou renda ou parcela e continua abaixo: exceção antiga
 * não vale. */
const fmtBRL = (v) => `R$ ${(Number(v) || 0).toLocaleString('pt-BR', {
  minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
function incomeRuleOf(lead, sale) {
  const monthlyIncome = lead ? num(lead.monthlyIncome) : null;
  const installment = Math.max(num(sale && sale.installmentOriginal) || 0,
    num(sale && sale.installmentReduced) || 0);
  const minimumIncome = installment > 0 ? Math.round(installment * 4 * 100) / 100 : null;
  const ex = sale && sale.incomeRuleException && typeof sale.incomeRuleException === 'object'
    ? sale.incomeRuleException : null;
  const exceptionValid = !!(ex && monthlyIncome > 0 && installment > 0
    && monthlyIncome < minimumIncome
    && num(ex.monthlyIncome) === monthlyIncome
    && num(ex.installment) === installment);
  return {
    monthlyIncome, installment: installment > 0 ? installment : null,
    minimumIncome, exception: ex, exceptionValid,
    ok: monthlyIncome > 0 && (minimumIncome === null || monthlyIncome >= minimumIncome),
  };
}
function incomeBelowItem(lead, sale) {
  const rule = incomeRuleOf(lead, sale);
  if (!(rule.monthlyIncome > 0) || rule.minimumIncome === null || rule.ok
    || rule.exceptionValid) return null;
  return `renda abaixo de 4x a parcela (parcela ${fmtBRL(rule.installment)} `
    + `exige renda de pelo menos ${fmtBRL(rule.minimumIncome)}; `
    + `renda informada ${fmtBRL(rule.monthlyIncome)})`;
}
/** Gestor finalizando com renda abaixo de 4x (e só isso faltando):
 *  grava a exceção na venda + auditoria e libera. Qualquer outra
 *  falta, ou outro papel, continua travando. */
function applyGestorIncomeException(lead, sale, user, missing) {
  if (!user || !isGestor(user) || !sale) return false;
  const item = incomeBelowItem(lead, sale);
  if (!item || missing.length !== 1 || missing[0] !== item) return false;
  const rule = incomeRuleOf(lead, sale);
  sale.incomeRuleException = {
    byUserId: user.id, byName: user.name, at: nowIso(),
    monthlyIncome: rule.monthlyIncome, installment: rule.installment,
    minimumIncome: rule.minimumIncome,
  };
  audit('sale.income_rule_exception', user, {
    saleId: sale.id || null, leadId: lead ? lead.id : null,
    monthlyIncome: rule.monthlyIncome, installment: rule.installment,
    minimumIncome: rule.minimumIncome,
  });
  return true;
}
function closingMissing(lead, sale) {
  const missing = [];
  if (!lead) return ['lead vinculado'];
  if (!fullName(lead.name)) missing.push('nome completo do cliente');
  if (digits(lead.phone).length < 10) missing.push('telefone/WhatsApp do cliente');
  if (!validEmail(lead.email)) missing.push('e-mail válido do cliente');
  if (!validCpf(lead.cpf)) missing.push('CPF válido do cliente');
  /* Ficha completa (2026-12-22): RG, CPF e todos os dados cadastrais
   * essenciais existentes travam o fechamento ganho. Complemento do
   * endereço é opcional (nem todo endereço tem). */
  if (!str(lead.rg)) missing.push('RG do cliente');
  if (!str(lead.rgIssuer)) missing.push('órgão emissor do RG do cliente');
  if (!isDateStr(lead.birthDate)) missing.push('data de nascimento do cliente');
  if (!MARITAL.includes(lead.maritalStatus)) missing.push('estado civil do cliente');
  if (!str(lead.profession)) missing.push('profissão do cliente');
  if (!(num(lead.monthlyIncome) > 0)) missing.push('renda mensal do cliente');
  if (!str(lead.address)) missing.push('endereço do cliente');
  if (!str(lead.addressNumber)) missing.push('número do endereço do cliente');
  if (!str(lead.neighborhood)) missing.push('bairro do cliente');
  if (!str(lead.city)) missing.push('cidade do cliente');
  if (!/^[A-Z]{2}$/.test(str(lead.state))) missing.push('UF do cliente');
  if (digits(lead.zipCode).length !== 8) missing.push('CEP do cliente');
  if (!SEGMENTS.includes(lead.segment)) missing.push('segmento');
  if (!SOURCES.includes(lead.source)) missing.push('captação');
  if (lead.maritalStatus === 'casado' || lead.maritalStatus === 'uniao_estavel') {
    const sp = lead.spouse || {};
    if (!fullName(sp.name)) missing.push('nome completo do cônjuge');
    if (digits(sp.phone).length < 10) missing.push('telefone do cônjuge');
    if (!validEmail(sp.email)) missing.push('e-mail válido do cônjuge');
    if (!validCpf(sp.cpf)) missing.push('CPF válido do cônjuge');
    if (!str(sp.rg)) missing.push('RG do cônjuge');
    if (!isDateStr(sp.birthDate)) missing.push('data de nascimento do cônjuge');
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
  const incomeItem = incomeBelowItem(lead, sale);
  if (incomeItem) missing.push(incomeItem);
  for (const key of REQUIRED_DOC_KEYS) {
    if (!documentFileExists(documentOf(lead.id, key))) {
      missing.push(`${docCategory(key).label.toLowerCase()} fixado`);
    }
  }
  return missing;
}
function assertClosingComplete(lead, sale, user) {
  const missing = closingMissing(lead, sale);
  if (missing.length && applyGestorIncomeException(lead, sale, user, missing)) return;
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
    birthdayGreetings: {},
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
const PUBLICATION_DAILY_GOAL_DEFAULT = 50;
const PUBLICATION_GOAL_MIN = 1;
const PUBLICATION_GOAL_MAX = 500;
/* Meta editável pelo gestor (pedido do Flavio, 2026-12-19): padrão da
 * equipe e, se quiser, meta individual por vendedor (novato com meta
 * menor), com volta ao padrão. Cada mudança fica em
 * publicationGoalChanges [{sellerId|null, goal|null, from}] e vale a
 * partir do dia seguinte à edição — nunca retroage: dia já passado ou
 * já lançado mantém a meta que tinha, e o saldo devedor acumulado não
 * some nem dobra. Sem mudança registrada, vale o padrão de 50 (base
 * antiga idêntica). goal null em mudança individual = voltar ao
 * padrão da equipe. Alerta de saldo = 2x a meta diária vigente. */
const publicationGoalChanges = () => (Array.isArray(db.publicationGoalChanges)
  ? db.publicationGoalChanges : [])
  .filter((c) => c && isDateStr(c.from)
    && (c.goal === null || (Number.isInteger(c.goal)
      && c.goal >= PUBLICATION_GOAL_MIN && c.goal <= PUBLICATION_GOAL_MAX)))
  .slice().sort((a, b) => String(a.from).localeCompare(String(b.from))
    || String(a.createdAt || '').localeCompare(String(b.createdAt || '')));
function publicationTeamGoalFor(date) {
  let goal = PUBLICATION_DAILY_GOAL_DEFAULT;
  for (const change of publicationGoalChanges()) {
    if (!change.sellerId && change.from <= date && change.goal !== null) goal = change.goal;
  }
  return goal;
}
function publicationGoalFor(sellerId, date) {
  let individual = undefined;
  for (const change of publicationGoalChanges()) {
    if (change.sellerId === sellerId && change.from <= date) individual = change.goal;
  }
  if (individual !== undefined && individual !== null) return individual;
  return publicationTeamGoalFor(date);
}
function publicationGoalInfo(sellerId, today) {
  const tomorrow = addDays(today, 1);
  /* Pendente = qualquer mudança futura que afeta este vendedor
   * (individual dele ou padrão da equipe); pendingGoal é a meta
   * efetiva de amanhã, já resolvida. */
  const pending = publicationGoalChanges()
    .filter((c) => c.from > today
      && (!c.sellerId || c.sellerId === sellerId))
    .shift() || null;
  return {
    dailyGoal: sellerId ? publicationGoalFor(sellerId, today)
      : publicationTeamGoalFor(today),
    tomorrowGoal: sellerId ? publicationGoalFor(sellerId, tomorrow)
      : publicationTeamGoalFor(tomorrow),
    individual: sellerId
      ? publicationGoalChanges().some((c) => c.sellerId === sellerId
        && c.from <= today && c.goal !== null
        && publicationGoalFor(sellerId, today) === c.goal
        && !publicationGoalChanges().some((later) => later.sellerId === sellerId
          && later.from <= today && later.from >= c.from && later !== c))
      : false,
    pendingGoal: pending
      ? (sellerId ? publicationGoalFor(sellerId, tomorrow)
        : publicationTeamGoalFor(tomorrow)) : null,
    pendingFrom: pending ? pending.from : null,
  };
}
const publicationAlertBalance = (dailyGoal) => dailyGoal * 2;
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
    const base = workday && !pause && !inactive
      ? publicationGoalFor(seller.id, date) : 0;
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
    base: isPublicationWorkday(today) ? publicationGoalFor(seller.id, today) : 0,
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
  const goalInfo = publicationGoalInfo(seller.id, today);
  let nextWorkday = addDays(today, 1);
  while (!isPublicationWorkday(nextWorkday)) nextWorkday = addDays(nextWorkday, 1);
  return {
    sellerId: seller.id, name: seller.name, teamId: seller.teamId || null,
    active: seller.active !== false,
    dailyGoal: goalInfo.dailyGoal, individualGoal: goalInfo.individual,
    pendingGoal: goalInfo.pendingGoal, pendingFrom: goalInfo.pendingFrom,
    alertBalance: publicationAlertBalance(goalInfo.dailyGoal),
    startDate: publicationStartDate(seller),
    goalsByDate,
    todayGoal: todayRow.goal, todayBase: todayRow.base,
    todayDone: todayRow.done, todayLaunched: todayRow.launched,
    todayPaused: todayRow.paused, todayWorkday: todayRow.workday,
    todayInactive: !!todayRow.inactive,
    balanceBeforeToday: todayRow.balanceBefore,
    missingToday: Math.max(0, todayRow.goal - todayRow.done),
    balance, nextGoal: publicationGoalFor(seller.id, nextWorkday)
      + Math.max(0, todayRow.goal - todayRow.done),
    alert: balance >= publicationAlertBalance(goalInfo.dailyGoal),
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
/* Ranking de publicações DO CICLO p/ o Modo TV (pedido do Flavio,
 * 2026-12-19): quem mais publicou no mês/ciclo, quem está entregando
 * a meta e o saldo devedor — zerando a cada ciclo novo, igual ao
 * restante da TV. Reaproveita o gráfico do mês (total/canais) e o
 * livro do saldo (meta de cada dia): mesmos números da aba
 * Publicações, sem regra duplicada. Esperado até hoje = soma dos 50
 * dos dias úteis do ciclo já fechados (hoje só entra depois do
 * lançamento, p/ não cobrar o dia ainda aberto; fim de semana, pausa
 * e período desligado não geram esperado). Dia de meta batida =
 * dia útil do ciclo em que fez >= meta daquele dia (50 + saldo que
 * vinha de antes). Saldo = saldo devedor no fechamento do ciclo
 * (hoje: o mesmo saldo do resumo da aba). */
function publicationCycleRanking(sellers, month, today) {
  const start = `${month}-01`;
  const end = addDays(`${shiftMonth(month, 1)}-01`, -1);
  const cutoff = today < start ? null : (today > end ? end : today);
  const chartRows = new Map(
    publicationChart(sellers, start, end).rows.map((r) => [r.sellerId, r]));
  const rows = sellers.map((seller) => {
    const chart = chartRows.get(seller.id) || { channels: {}, total: 0, launchedDays: 0 };
    let expected = 0; let goalDays = 0; let goalHitDays = 0; let balance = 0;
    if (cutoff) {
      const ledger = publicationLedger(seller, cutoff);
      for (const row of ledger) {
        if (row.date < start || row.date > cutoff) continue;
        if (row.base > 0 && !(row.date === today && !row.launched)) {
          expected += row.base;
          goalDays += 1;
          if (row.done >= row.goal) goalHitDays += 1;
        }
      }
      const last = ledger.length ? ledger[ledger.length - 1] : null;
      if (last && last.date >= start) {
        balance = (cutoff === today && !last.launched)
          ? last.balanceBefore : last.balanceAfter;
      }
    }
    return {
      sellerId: seller.id, name: seller.name, teamId: seller.teamId || null,
      active: seller.active !== false,
      channels: chart.channels, total: chart.total,
      launchedDays: chart.launchedDays,
      dailyGoal: publicationGoalFor(seller.id, cutoff || today),
      expected, goalDays, goalHitDays,
      deliveryPct: expected > 0
        ? Math.round((chart.total / expected) * 1000) / 10 : null,
      balance,
    };
  }).sort((a, b) => b.total - a.total
    || (b.deliveryPct == null ? -1 : b.deliveryPct)
      - (a.deliveryPct == null ? -1 : a.deliveryPct)
    || b.goalHitDays - a.goalHitDays
    || String(a.name).localeCompare(String(b.name), 'pt-BR'));
  return { month, start, end, cutoff, rows };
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
  const teamGoalInfo = publicationGoalInfo(null, today);
  return {
    dailyGoal: teamGoalInfo.dailyGoal,
    pendingGoal: teamGoalInfo.pendingGoal,
    pendingFrom: teamGoalInfo.pendingFrom,
    alertBalance: publicationAlertBalance(teamGoalInfo.dailyGoal),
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
    cycle: publicationCycleRanking(visible, month, today),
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

/* ---------- Premiação / Destaques (pedido do Flavio, 2026-12-20) ----------
 * Área só do gestor: melhor vendedor do mês, do trimestre e do ano
 * (e períodos anteriores), sem pesar o CRM — cálculo sob demanda,
 * em uma passada sobre vendas e publicações, só quando a aba abre.
 * Critério igual ao restante do CRM: venda APROVADA conta pela data
 * da venda; venda de teste NÃO entra (destaque é resultado real).
 * Publicações e indicações fechadas são destaques complementares.
 * Nenhum prêmio em dinheiro é calculado aqui: quem define é o gestor. */
const PREMIACAO_PERIODOS = ['mes', 'trimestre', 'ano'];
function premiacaoPeriod(periodo, refMonth) {
  const ref = isMonthStr(refMonth) ? refMonth : todaySP().slice(0, 7);
  const year = Number(ref.slice(0, 4));
  const month = Number(ref.slice(5, 7));
  if (periodo === 'ano') {
    return { periodo, ref: `${year}-01`, start: `${year}-01-01`, end: `${year}-12-31`,
      label: `Ano de ${year}`, prevRef: `${year - 1}-01`, nextRef: `${year + 1}-01` };
  }
  if (periodo === 'trimestre') {
    const firstMonth = Math.floor((month - 1) / 3) * 3 + 1;
    const startMonth = `${year}-${String(firstMonth).padStart(2, '0')}`;
    const endMonth = shiftMonth(startMonth, 2);
    return { periodo, ref: startMonth, start: `${startMonth}-01`,
      end: addDays(`${shiftMonth(startMonth, 3)}-01`, -1),
      label: `${Math.floor((month - 1) / 3) + 1}º trimestre de ${year} (${startMonth} a ${endMonth})`,
      prevRef: shiftMonth(startMonth, -3), nextRef: shiftMonth(startMonth, 3) };
  }
  return { periodo: 'mes', ref, start: `${ref}-01`,
    end: addDays(`${shiftMonth(ref, 1)}-01`, -1), label: ref,
    prevRef: shiftMonth(ref, -1), nextRef: shiftMonth(ref, 1) };
}
function premiacaoRanking({ sellers, sales, publications, leads, start, end }) {
  const leadByIdMap = new Map((leads || []).map((l) => [l.id, l]));
  const rows = new Map();
  const rowOf = (sellerId) => {
    let row = rows.get(sellerId);
    if (!row) {
      row = { salesTotal: 0, salesCount: 0, referralCount: 0, referralTotal: 0,
        publicationsTotal: 0, publicationDays: 0 };
      rows.set(sellerId, row);
    }
    return row;
  };
  for (const sale of sales || []) {
    if (sale.status !== 'aprovada' || sale.isTest || !sale.date
      || sale.date < start || sale.date > end) continue;
    const row = rowOf(sale.sellerId);
    row.salesTotal += numOr(sale.value, 0);
    row.salesCount += 1;
    if (referralOfSale(sale, leadByIdMap).source === 'indicacao') {
      row.referralCount += 1;
      row.referralTotal += numOr(sale.value, 0);
    }
  }
  for (const entry of publications || []) {
    if (!entry.date || entry.date < start || entry.date > end) continue;
    const row = rowOf(entry.sellerId);
    let total = 0;
    for (const ch of PUBLICATION_CHANNELS) {
      total += Math.max(0, Math.round(numOr(entry.channels && entry.channels[ch.id], 0)));
    }
    row.publicationsTotal += total;
    row.publicationDays += 1;
  }
  const byName = (a, b) => String(a.name).localeCompare(String(b.name), 'pt-BR');
  const ranking = (sellers || [])
    .filter((seller) => seller.active !== false || rows.has(seller.id))
    .map((seller) => {
      const row = rows.get(seller.id) || { salesTotal: 0, salesCount: 0,
        referralCount: 0, referralTotal: 0, publicationsTotal: 0, publicationDays: 0 };
      return {
        sellerId: seller.id, name: seller.name, teamId: seller.teamId || null,
        active: seller.active !== false,
        salesTotal: row.salesTotal, salesCount: row.salesCount,
        ticketAverage: row.salesCount
          ? Math.round((row.salesTotal / row.salesCount) * 100) / 100 : 0,
        referralCount: row.referralCount, referralTotal: row.referralTotal,
        publicationsTotal: row.publicationsTotal,
        publicationDays: row.publicationDays,
      };
    })
    .sort((a, b) => b.salesTotal - a.salesTotal || b.salesCount - a.salesCount
      || b.referralCount - a.referralCount || byName(a, b));
  const topOf = (key, tieKey) => {
    const sorted = ranking.slice().sort((a, b) => b[key] - a[key]
      || b[tieKey] - a[tieKey] || byName(a, b));
    const top = sorted[0];
    return top && top[key] > 0 ? top : null;
  };
  return {
    ranking,
    totals: {
      salesTotal: ranking.reduce((sum, r) => sum + r.salesTotal, 0),
      salesCount: ranking.reduce((sum, r) => sum + r.salesCount, 0),
      referralCount: ranking.reduce((sum, r) => sum + r.referralCount, 0),
      publicationsTotal: ranking.reduce((sum, r) => sum + r.publicationsTotal, 0),
    },
    highlights: {
      bestSeller: topOf('salesTotal', 'salesCount'),
      mostSales: topOf('salesCount', 'salesTotal'),
      mostPublications: topOf('publicationsTotal', 'publicationDays'),
      mostReferrals: topOf('referralCount', 'referralTotal'),
    },
  };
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

/* ---------- Notificação de ultrapassagem no ranking (2026-12-19) ----------
 * Pedido do Flavio: quem for ultrapassado no ranking de vendas do
 * ciclo é avisado dentro do CRM para vender mais e voltar ao Top 3
 * ou ao Top 1 — game mais competitivo, sem WhatsApp externo.
 * Regras: só venda real APROVADA do ciclo atual gera aviso (venda de
 * teste e venda de mês passado não); só quem estava no pódio (Top 3,
 * com venda no ciclo) e perdeu posição para o vendedor desta venda
 * recebe — perdeu o 1º lugar, saiu do Top 3 ou foi passado dentro
 * do pódio. Empate (mesmo total e cotas) não é ultrapassagem.
 * Uma notificação por ultrapassagem real, com o valor que falta
 * para retomar a posição; lida não repete. Só nome/posição/valor do
 * ranking interno (já visível na TV) — nunca cliente/comissão. */
function salesRankingRows(bySeller) {
  const rows = db.sellers
    .filter((s) => s.active || ((bySeller.get(s.id) || {}).count > 0))
    .map((s) => {
      const t = bySeller.get(s.id) || { total: 0, count: 0 };
      return {
        sellerId: s.id, name: s.name, active: !!s.active,
        total: t.total, count: t.count,
      };
    })
    .sort((a, b) => b.total - a.total || b.count - a.count);
  for (const row of rows) {
    row.position = 1 + rows.filter((other) =>
      other.total > row.total
      || (other.total === row.total && other.count > row.count)).length;
  }
  return rows;
}
function recordRankOvertakeNotifications(sale, before) {
  if (!sale || sale.isTest || !sale.sellerId || !before) return [];
  const month = str(sale.date).slice(0, 7);
  if (!month || month !== todaySP().slice(0, 7)) return [];
  const beforeRows = salesRankingRows(before.bySeller);
  const afterRows = salesRankingRows(celebrationSnapshot(month).bySeller);
  const beforeById = new Map(beforeRows.map((r) => [r.sellerId, r]));
  const afterById = new Map(afterRows.map((r) => [r.sellerId, r]));
  const overtakerBefore = beforeById.get(sale.sellerId);
  const overtakerAfter = afterById.get(sale.sellerId);
  if (!overtakerAfter || overtakerAfter.total <= 0) return [];
  const strictlyAhead = (a, b) => !!a && !!b
    && (a.total > b.total || (a.total === b.total && a.count > b.count));
  if (!Array.isArray(db.rankNotifications)) db.rankNotifications = [];
  const created = [];
  for (const row of beforeRows) {
    if (row.sellerId === sale.sellerId || !row.active) continue;
    if (row.total <= 0 || row.position > 3) continue; // só quem estava no pódio
    const after = afterById.get(row.sellerId);
    if (!after || after.position <= row.position) continue; // não perdeu posição
    if (!strictlyAhead(overtakerAfter, after)) continue;
    if (strictlyAhead(overtakerBefore, row)) continue; // já estava na frente
    const kind = row.position === 1 ? 'lost_first'
      : after.position > 3 ? 'left_top3' : 'overtaken_top3';
    /* Valor que falta: p/ retomar a liderança/posição, compara com
       quem passou; p/ voltar ao Top 3, com quem ocupa o 3º lugar. */
    let target = overtakerAfter;
    if (kind === 'left_top3') {
      const third = afterRows.filter((r) => r.position === 3)
        .sort((a, b) => a.total - b.total || a.count - b.count)[0];
      if (third) target = third;
    }
    const missingValue = Math.max(0,
      Math.round((target.total - after.total) * 100) / 100);
    const missingText = missingValue > 0
      ? `Faltam ${fmtMoney(missingValue)}`
      : 'Uma venda a mais';
    const message = kind === 'lost_first'
      ? `🏁 Você perdeu o 1º lugar para ${overtakerAfter.name}. ${missingText} para retomar a liderança. Bora vender!`
      : kind === 'left_top3'
        ? `🏎️ ${overtakerAfter.name} te passou e assumiu o ${overtakerAfter.position}º lugar — você saiu do Top 3. ${missingText} para você voltar ao Top 3. Bora vender!`
        : `🏎️ ${overtakerAfter.name} te passou e assumiu o ${overtakerAfter.position}º lugar. ${missingText} para você retomar o ${row.position}º lugar. Bora vender!`;
    const notification = {
      id: uid(), sellerId: row.sellerId,
      overtakerId: sale.sellerId, overtakerName: overtakerAfter.name,
      month, kind,
      fromPosition: row.position, toPosition: after.position,
      overtakerPosition: overtakerAfter.position,
      missingValue, message, saleId: sale.id,
      createdAt: nowIso(), readAt: null, readBy: null,
    };
    db.rankNotifications.push(notification);
    created.push(notification);
  }
  if (db.rankNotifications.length > 1000) {
    db.rankNotifications = db.rankNotifications.slice(-1000);
  }
  return created;
}
/* Quem vê: vendedor só as dele; gestor o histórico todo (quem foi
   avisado e se já leu); administrativo não recebe. Mais recentes
   primeiro, histórico curto p/ não pesar o estado. */
function rankNotificationsFor(user) {
  const all = (db.rankNotifications || [])
    .slice()
    .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));
  if (isGestor(user)) return all.slice(0, 50);
  if (isVendedor(user) && user.sellerId) {
    return all.filter((n) => n.sellerId === user.sellerId).slice(0, 20);
  }
  return [];
}

/* ---- Relatório do ponto eletrônico (integração ponto → CRM) ----
 * No fim do ciclo o ponto envia o relatório (resumo + funcionários
 * + CSV do contador) p/ POST /api/integracao/ponto-relatorio, com
 * o segredo compartilhado no cabeçalho x-ss-integration-secret.
 * Um relatório por ciclo: pendente pode ser atualizado por reenvio;
 * aprovado/enviado nunca é sobrescrito. Gestor/administrativo
 * conferem na aba Administrativo, aprovam e registram o envio ao
 * contador. Vendedor nunca recebe (nem no estado, nem o arquivo). */
const PONTO_REPORT_STATUSES = ['pendente', 'aprovado', 'enviado'];
const PONTO_CSV_MAX_CHARS = 4 * 1024 * 1024;
function pontoSecretOk(candidate, secret) {
  if (typeof candidate !== 'string' || !candidate) return false;
  /* Compara hashes: tempo constante e sem vazar o tamanho. */
  const a = crypto.createHash('sha256').update(candidate).digest();
  const b = crypto.createHash('sha256').update(secret).digest();
  return crypto.timingSafeEqual(a, b);
}
const pontoCut = (v, max) => str(v).slice(0, max);
const pontoCount = (v) => {
  const n = Number(v);
  return Number.isFinite(n) ? Math.min(10000000, Math.max(0, Math.round(n))) : 0;
};
function sanitizePontoSummary(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw bad('Resumo do relatório do ponto inválido.');
  }
  const details = Array.isArray(raw.inconsistencyDetails)
    ? raw.inconsistencyDetails : [];
  return {
    employees: pontoCount(raw.employees),
    workedMinutes: pontoCount(raw.workedMinutes),
    worked: pontoCut(raw.worked, 40),
    absences: pontoCount(raw.absences),
    lateMinutes: pontoCount(raw.lateMinutes),
    overtimeMinutes: pontoCount(raw.overtimeMinutes),
    overtime: pontoCut(raw.overtime, 40),
    inconsistencies: pontoCount(raw.inconsistencies),
    inconsistencyDetails: details.slice(0, 1000)
      .filter((d) => d && typeof d === 'object' && !Array.isArray(d))
      .map((d) => ({
        employeeName: pontoCut(d.employeeName, 160),
        date: isDateStr(d.date) ? d.date : pontoCut(d.date, 20),
        type: pontoCut(d.type, 60),
        label: pontoCut(d.label, 200),
      })),
  };
}
function sanitizePontoEmployees(raw) {
  if (!Array.isArray(raw)) throw bad('Lista de funcionários do relatório do ponto inválida.');
  return raw.slice(0, 500)
    .filter((e) => e && typeof e === 'object' && !Array.isArray(e))
    .map((e) => ({
      name: pontoCut(e.name, 160),
      email: pontoCut(e.email, 254),
      worked: pontoCut(e.worked, 40),
      workedMinutes: pontoCount(e.workedMinutes),
      absences: pontoCount(e.absences),
      lateMinutes: pontoCount(e.lateMinutes),
      overtime: pontoCut(e.overtime, 40),
      overtimeMinutes: pontoCount(e.overtimeMinutes),
      inconsistencies: pontoCount(e.inconsistencies),
      presentDays: pontoCount(e.presentDays),
      scheduledWorkDays: pontoCount(e.scheduledWorkDays),
      restDays: pontoCount(e.restDays),
    }));
}
function sanitizePontoFileName(raw, cycle) {
  const base = pontoCut(raw, 120).split(/[\\/]/).pop()
    .replace(/[^A-Za-z0-9._-]/g, '-').replace(/^\.+/, '');
  if (!base || !/\.csv$/i.test(base)) return `ponto-${cycle}.csv`;
  return base;
}
/** Relatório p/ o frontend: tudo menos o CSV (que só sai no download). */
function publicPontoReport(report) {
  return {
    id: report.id, cycle: report.cycle,
    generatedAt: report.generatedAt || null,
    receivedAt: report.receivedAt || null,
    updatedAt: report.updatedAt || null,
    summary: report.summary || null,
    employees: Array.isArray(report.employees) ? report.employees : [],
    fileName: report.fileName || `ponto-${report.cycle}.csv`,
    status: PONTO_REPORT_STATUSES.includes(report.status) ? report.status : 'pendente',
    approvedBy: report.approvedBy || null,
    approvedByName: report.approvedByName || null,
    approvedAt: report.approvedAt || null,
    sentBy: report.sentBy || null,
    sentByName: report.sentByName || null,
    sentAt: report.sentAt || null,
  };
}
function pontoReportsFor(user) {
  if (!isGestor(user) && !isAdministrativo(user)) return [];
  return [...(db.pontoReports || [])]
    .sort((a, b) => String(b.cycle).localeCompare(String(a.cycle)))
    .map(publicPontoReport);
}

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
  /* Lembretes de aniversário/datas comemorativas: mesma visibilidade
     dos leads (vendedor só a carteira dele; gestão e administrativo
     veem todos, administrativo só lê). */
  const sellerNameById = new Map(db.sellers.map((s) => [s.id, s.name]));
  const reminders = upcomingReminders(leads, today,
    (sellerId) => sellerNameById.get(sellerId) || '');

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
    ranking, teamRanking, activityRankings, charts, referrals, followUps, reminders,
    rankNotifications: rankNotificationsFor(user),
    /* Relatório do ponto: só gestor/administrativo, sem o CSV. */
    pontoReports: pontoReportsFor(user),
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

/* Premiação/Destaques: SÓ gestor (Flavio e Mikaele). Administrativo
 * e vendedor recebem 403 e nenhum dado trafega para eles. */
route('GET', '/api/premiacao', (req, res, body, params, query) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'],
    'Premiação e destaques são só do gestor. Administrativo e vendedor não têm acesso.');
  const periodo = PREMIACAO_PERIODOS.includes(query.get('periodo'))
    ? query.get('periodo') : 'mes';
  const period = premiacaoPeriod(periodo, query.get('ref'));
  const result = premiacaoRanking({
    sellers: db.sellers, sales: db.sales,
    publications: db.publications || [], leads: db.leads,
    start: period.start, end: period.end,
  });
  return { ...period, ...result };
});

// Leads ---------------------------------------------------------------------
route('POST', '/api/leads', (req, res, body) => {
  const user = requireUser(req);
  requireNotAdministrativo(user);
  const lead = newLead(body, user);
  if (lead.stage === 'fechado_ganho') assertClosingComplete(lead, body, user);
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
    assertClosingComplete(nextLead, sale, user);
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
      if (missing.length && applyGestorIncomeException(nextLead, sale, user, missing)) continue;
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
/* "Já parabenizei": marca o aniversário DESTE ciclo (ocorrência de
   hoje até 7 dias) como parabenizado, com quem e quando. Repetir a
   marcação no mesmo ano não duplica nem troca o registro original;
   no ano seguinte o lembrete volta limpo. Administrativo só lê. */
route('POST', '/api/leads/:id/birthday-greeted', (req, res, body, params) => {
  const user = requireUser(req);
  requireNotAdministrativo(user);
  const lead = findOr404(db.leads, params.id, 'Lead');
  assertOwns(user, lead.sellerId);
  if (!isDateStr(lead.birthDate)) {
    throw bad('Este cliente ainda não tem data de nascimento cadastrada.');
  }
  const next = nextBirthday(lead.birthDate, todaySP());
  if (!next || next.daysUntil > 7) {
    throw bad('O aniversário deste cliente não está nos próximos 7 dias.');
  }
  if (!lead.birthdayGreetings || typeof lead.birthdayGreetings !== 'object'
    || Array.isArray(lead.birthdayGreetings)) lead.birthdayGreetings = {};
  const key = String(next.year);
  if (!lead.birthdayGreetings[key]) {
    lead.birthdayGreetings[key] = {
      byUserId: user.id, byName: user.name, at: nowIso(),
    };
    lead.updatedAt = nowIso();
    saveDb();
    audit('lead.birthday_greeted', user, { leadId: lead.id, year: next.year });
  }
  return { ok: true, leadId: lead.id, year: next.year, greeted: lead.birthdayGreetings[key] };
});

/* Notificação de ultrapassagem: só o próprio vendedor avisado marca
   como lida (gestor vê o histórico, mas não apaga o aviso alheio;
   gestor vinculado a um vendedor marca as dele). Repetir a marcação
   não troca quem/quando leu. */
route('POST', '/api/rank-notifications/read-all', (req) => {
  const user = requireUser(req);
  if (!user.sellerId) throw forbidden('Só o vendedor avisado marca a notificação como lida.');
  let marked = 0;
  for (const n of db.rankNotifications || []) {
    if (n.sellerId === user.sellerId && !n.readAt) {
      n.readAt = nowIso(); n.readBy = user.id; marked += 1;
    }
  }
  if (marked) {
    saveDb();
    audit('rank.notification_read_all', user, { sellerId: user.sellerId, marked });
  }
  return { ok: true, marked };
});
route('POST', '/api/rank-notifications/:id/read', (req, res, body, params) => {
  const user = requireUser(req);
  const notification = findOr404(db.rankNotifications || [], params.id, 'Notificação');
  if (!user.sellerId || notification.sellerId !== user.sellerId) {
    throw forbidden('Só o vendedor avisado marca a notificação como lida.');
  }
  if (!notification.readAt) {
    notification.readAt = nowIso();
    notification.readBy = user.id;
    saveDb();
    audit('rank.notification_read', user, {
      sellerId: notification.sellerId, kind: notification.kind,
    });
  }
  return { ok: true, notification };
});

// Ficha cadastral -----------------------------------------------------------
/**
 * A ficha é da SS Capital Prime (não é dentro do sistema da administradora):
 * o administrativo abre a ficha no nosso CRM e usa os dados organizados
 * como guia/fonte enquanto preenche no sistema da administradora.
 * Gestor e administrativo preenchem qualquer uma; vendedor completa
 * a ficha dos próprios clientes (2026-12-22) e não vê a de alheio.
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
    /* Vendedor completa a ficha dos próprios clientes (regra do
     * Flavio, 2026-12-22: RG, CPF e todos os dados no fechamento);
     * cliente alheio continua invisível (assertOwns nas rotas). */
    canEdit: isGestor(user) || isAdministrativo(user)
      || (isVendedor(user) && !!user.sellerId && lead.sellerId === user.sellerId),
    incomeRule: sale ? incomeRuleOf(lead, sale) : null,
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
  const lead = findOr404(db.leads, params.id, 'Cliente');
  /* Gestor/administrativo preenchem qualquer ficha; vendedor só a
   * dos próprios clientes (alheio = 404, igual a inexistente). */
  assertOwns(user, lead.sellerId);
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
    if (missing.length && !applyGestorIncomeException(nextLead, nextSale, user, missing)) {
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
  /* Renda do fechamento (body.monthlyIncome) grava no cadastro do
   * cliente; confere em cópia p/ falha da trava não deixar nada. */
  const leadForCheck = { ...lead };
  if (body.monthlyIncome !== undefined) {
    leadForCheck.monthlyIncome = numField(body.monthlyIncome, 'Renda mensal');
  }
  assertClosingComplete(leadForCheck, sale, user); // TRAVA: 422 + missing[]
  lead.monthlyIncome = leadForCheck.monthlyIncome;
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
  const leadForCheck = { ...lead };
  if (body.monthlyIncome !== undefined) {
    leadForCheck.monthlyIncome = numField(body.monthlyIncome, 'Renda mensal');
  }
  assertClosingComplete(leadForCheck, sale, user);
  lead.monthlyIncome = leadForCheck.monthlyIncome;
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
  if (body && body.monthlyIncome !== undefined) {
    lead.monthlyIncome = numField(body.monthlyIncome, 'Renda mensal');
  }
  backfillSaleFromLead(sale, lead); // mesmo sem corpo: vazio herda do lead
  assertClosingComplete(lead, sale, user);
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
    if (missing.length
      && !applyGestorIncomeException(leadForCheck, sale, user, missing)) {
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
  /* Ultrapassagem no pódio: quem perdeu posição p/ esta venda é
     avisado dentro do CRM (cartão no Painel + toast ao vivo pelo
     refresh da festa). Uma vez por ultrapassagem real. */
  const rankNotifications = decision === 'aprovada'
    ? recordRankOvertakeNotifications(sale, before) : [];
  saveDb();
  audit(decision === 'aprovada' ? 'sale.approved' : 'sale.returned', user, {
    saleId: sale.id, leadId: sale.leadId, code: sale.code || null,
  });
  for (const n of rankNotifications) {
    audit('rank.overtaken', user, {
      saleId: sale.id, sellerId: n.sellerId, overtakerId: n.overtakerId,
      kind: n.kind, fromPosition: n.fromPosition, toPosition: n.toPosition,
    });
  }
  if (celebration) broadcastCelebration(celebration);
  return celebration
    ? { ...sale, celebration: publicCelebration(celebration), rankNotifications }
    : sale;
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
    referralName: 160, referralPhone: 40, referralNote: 2000,
  };
  for (const [key, max] of Object.entries(caps)) {
    if (body[key] !== undefined) survey[key] = capStr(body[key], max, 'Campo do levantamento');
  }
  if (body.value !== undefined) survey.value = numField(body.value, 'Valor do levantamento') ?? 0;
  if (body.installment !== undefined) survey.installment = numField(body.installment, 'Parcela') ?? 0;
  if (body.entryAvailable !== undefined) survey.entryAvailable = numField(body.entryAvailable, 'Entrada disponível');
  if (body.maritalStatus !== undefined) {
    survey.maritalStatus = enumOr(body.maritalStatus, MARITAL, 'solteiro', 'Estado civil');
  }
  for (const key of ['knowsConsorcio', 'knowsFinanciamento', 'knowsEmprestimo', 'restriction', 'knowsGuarantor', 'referralAsked']) {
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
    installment: 0, entryAvailable: null, urgency: '', deadline: '', decisor: '', maritalStatus: 'solteiro',
    knowsConsorcio: false, knowsFinanciamento: false, knowsEmprestimo: false,
    restriction: false, restrictionWhat: '', bank: '', hasGuarantor: 'nao_sabe',
    knowsGuarantor: false, guarantorWho: '',
    referralAsked: false, referralName: '', referralPhone: '', referralNote: '',
    createdAt: nowIso(),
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
  const nextGoal = publicationGoalFor(seller.id, nextDate) + missing;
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


/* Editar meta diária de publicações: só gestor. Vale a partir de
 * amanhã (from = hoje+1) p/ não mudar dia já lançado nem o saldo
 * acumulado. sellerId ausente = padrão da equipe; com sellerId =
 * meta individual; goal null com sellerId = voltar ao padrão.
 * Editar de novo no mesmo dia substitui a mudança pendente. */
route('PUT', '/api/publications/goal', (req, res, body) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor edita a meta de publicações.');
  const sellerId = str(body.sellerId) || null;
  const seller = sellerId ? findOr404(db.sellers, sellerId, 'Vendedor') : null;
  let goal = null;
  if (body.goal !== null && body.goal !== undefined && body.goal !== '') {
    const n = num(body.goal);
    if (n === null || !Number.isInteger(n)
      || n < PUBLICATION_GOAL_MIN || n > PUBLICATION_GOAL_MAX) {
      throw bad(`Meta de publicações inválida. Use um número inteiro de ${PUBLICATION_GOAL_MIN} a ${PUBLICATION_GOAL_MAX} por dia.`);
    }
    goal = n;
  } else if (!seller) {
    throw bad('Informe a meta diária da equipe.');
  }
  const today = todaySP();
  const effectiveFrom = addDays(today, 1);
  const fromGoal = publicationGoalFor(sellerId, effectiveFrom);
  if (!Array.isArray(db.publicationGoalChanges)) db.publicationGoalChanges = [];
  db.publicationGoalChanges = db.publicationGoalChanges
    .filter((c) => !((c.sellerId || null) === sellerId && c.from === effectiveFrom));
  const change = {
    id: uid(), sellerId, sellerName: seller ? seller.name : null,
    goal, from: effectiveFrom,
    createdByUserId: user.id, createdByName: user.name, createdAt: nowIso(),
  };
  db.publicationGoalChanges.push(change);
  saveDb();
  audit('publication.goal_changed', user, {
    sellerId, fromGoal, toGoal: goal, effectiveFrom,
  });
  const toGoal = publicationGoalFor(sellerId, effectiveFrom);
  return {
    ok: true, sellerId, goal, effectiveFrom,
    dailyGoalToday: sellerId ? publicationGoalFor(sellerId, today)
      : publicationTeamGoalFor(today),
    message: seller
      ? (goal === null
        ? `${seller.name} volta à meta padrão da equipe (${toGoal}/dia) a partir de amanhã. O saldo acumulado não muda.`
        : `Meta de ${seller.name}: ${goal} publicações por dia a partir de amanhã. Hoje e o saldo acumulado não mudam.`)
      : `Meta da equipe: ${goal} publicações por dia a partir de amanhã. Hoje e o saldo acumulado não mudam.`,
  };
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

// Relatório do ponto (integração ponto → CRM) -------------------------------
/* Recebimento servidor→servidor (sem login, sem cookie do código de
 * acesso e sem trava de mesma origem — ver accessGate/handle): quem
 * autentica é o segredo compartilhado do ambiente. Idempotente por
 * ciclo: pendente atualiza no reenvio; aprovado/enviado nunca é
 * sobrescrito (responde duplicate:true p/ o ponto parar de tentar).
 * Auditoria sem segredo e sem CSV. */
route('POST', '/api/integracao/ponto-relatorio', (req, res, body) => {
  const integrationSecret = resolveSsIntegrationSecret();
  if (integrationSecret.length < 16) {
    return {
      status: 503,
      body: {
        error: 'Integração com o ponto não configurada no servidor.',
        integrationNotConfigured: true,
      },
    };
  }
  if (!pontoSecretOk(req.headers['x-ss-integration-secret'], integrationSecret)) {
    return { status: 401, body: { error: 'Segredo de integração inválido.' } };
  }
  const cycle = str(body.cycle);
  if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(cycle)) {
    throw bad('Ciclo do relatório do ponto inválido (esperado AAAA-MM).');
  }
  if (typeof body.csv !== 'string' || !body.csv.trim()) {
    throw bad('Arquivo CSV do relatório do ponto vazio ou inválido.');
  }
  if (body.csv.length > PONTO_CSV_MAX_CHARS) {
    throw new HttpError(413, 'Arquivo CSV do relatório do ponto muito grande (limite de 4 MB).');
  }
  const summary = sanitizePontoSummary(body.summary);
  const employees = sanitizePontoEmployees(body.employees);
  const generatedAt = Number.isFinite(Date.parse(str(body.generatedAt)))
    ? new Date(str(body.generatedAt)).toISOString() : nowIso();
  const fileName = sanitizePontoFileName(body.fileName, cycle);
  if (!Array.isArray(db.pontoReports)) db.pontoReports = [];
  const existing = db.pontoReports.find((r) => r.cycle === cycle);
  if (existing && existing.status !== 'pendente') {
    audit('ponto-report.duplicate-ignored', null, {
      reportId: existing.id, cycle, status: existing.status,
    });
    return { ok: true, duplicate: true, status: existing.status, cycle };
  }
  if (existing) {
    existing.generatedAt = generatedAt;
    existing.updatedAt = nowIso();
    existing.summary = summary;
    existing.employees = employees;
    existing.fileName = fileName;
    existing.csv = body.csv;
    saveDb();
    audit('ponto-report.updated', null, { reportId: existing.id, cycle });
    return { ok: true, duplicate: false, updated: true, status: 'pendente', cycle };
  }
  const report = {
    id: uid(), cycle, generatedAt, receivedAt: nowIso(), updatedAt: null,
    summary, employees, fileName, csv: body.csv, status: 'pendente',
    approvedBy: null, approvedByName: null, approvedAt: null,
    sentBy: null, sentByName: null, sentAt: null,
  };
  db.pontoReports.push(report);
  saveDb();
  audit('ponto-report.received', null, { reportId: report.id, cycle });
  return { status: 201, body: { ok: true, duplicate: false, status: 'pendente', cycle } };
});
/* Conferência na aba Administrativo: aprovar (pendente → aprovado)
 * e registrar o envio ao contador (aprovado → enviado). Repetir a
 * ação já feita é idempotente e não troca quem aprovou/enviou. */
route('POST', '/api/ponto-reports/:id/approve', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor', 'administrativo'],
    'Só gestor ou administrativo pode aprovar o relatório do ponto.');
  const report = findOr404(db.pontoReports || [], params.id, 'Relatório do ponto');
  if (report.status === 'pendente') {
    report.status = 'aprovado';
    report.approvedBy = user.id;
    report.approvedByName = user.name;
    report.approvedAt = nowIso();
    saveDb();
    audit('ponto-report.approved', user, { reportId: report.id, cycle: report.cycle });
  }
  return { ok: true, report: publicPontoReport(report) };
});
route('POST', '/api/ponto-reports/:id/sent', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor', 'administrativo'],
    'Só gestor ou administrativo pode registrar o envio do relatório do ponto.');
  const report = findOr404(db.pontoReports || [], params.id, 'Relatório do ponto');
  if (report.status === 'pendente') {
    throw new HttpError(409,
      'Aprove a conferência do relatório do ponto antes de registrar o envio ao contador.');
  }
  if (report.status === 'aprovado') {
    report.status = 'enviado';
    report.sentBy = user.id;
    report.sentByName = user.name;
    report.sentAt = nowIso();
    saveDb();
    audit('ponto-report.sent', user, { reportId: report.id, cycle: report.cycle });
  }
  return { ok: true, report: publicPontoReport(report) };
});
/** Download do CSV do contador: só gestor/administrativo. */
function servePontoReportFile(req, res, reportId) {
  const user = requireUser(req);
  requireRole(user, ['gestor', 'administrativo'],
    'Só gestor ou administrativo pode baixar o relatório do ponto.');
  const report = findOr404(db.pontoReports || [], reportId, 'Relatório do ponto');
  const fileName = sanitizePontoFileName(report.fileName, report.cycle);
  const bytes = Buffer.from(typeof report.csv === 'string' ? report.csv : '', 'utf8');
  if (req.method === 'GET') {
    audit('ponto-report.downloaded', user, { reportId: report.id, cycle: report.cycle });
  }
  res.writeHead(200, {
    ...securityHeaders(req),
    'Content-Type': 'text/csv; charset=utf-8',
    'Cache-Control': 'private, no-store',
    'Content-Disposition': `attachment; filename="${fileName}"; filename*=UTF-8''${encodeURIComponent(fileName)}`,
    'Content-Length': bytes.length,
  });
  return res.end(req.method === 'HEAD' ? undefined : bytes);
}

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
    'publications', 'publicationPauses', 'rankNotifications', 'pontoReports']) {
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
  + "script-src 'self'; worker-src 'self'; manifest-src 'self'; connect-src 'self'; "
  + "frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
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
// Ícones do PWA (2026-12-19, pedido do Flavio: instalar na tela
// inicial; diferenciados na mesma noite porque CRM e ponto ficaram
// iguais): símbolo SS dourado da logo aprovada sobre o azul-marinho
// da marca (#0a1428) com faixa dourada "CRM" + gráfico embaixo —
// o ponto usa faixa branca "PONTO" + relógio, p/ diferenciar de
// relance na tela inicial. Fontes em public/icon-192.png, icon-512.png,
// icon-maskable-512.png (respiro maior p/ máscara do Android) e
// apple-touch-icon.png (180, iPhone). Embutidos em base64 como a
// logo/banner: a publicação achatada só sobe texto UTF-8. Se a logo
// mudar, regenere os blocos a partir das fontes em public/.
// BEGIN ICON_192_PNG_BASE64
const ICON_192_PNG_BASE64 = [
  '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'
].join('');
// END ICON_192_PNG_BASE64
// BEGIN ICON_512_PNG_BASE64
const ICON_512_PNG_BASE64 = [
  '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'
].join('');
// END ICON_512_PNG_BASE64
// BEGIN ICON_MASKABLE_512_PNG_BASE64
const ICON_MASKABLE_512_PNG_BASE64 = [
  'iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAIAAAB7GkOtAAD5MElEQVR42uz9d7yn11neC1/3vdZ6yq/sOn1GZVQtS7IkF8m9YzDGMSZxKKEkIZ',
  'ACISeEvOFATjjhTQ7Jm5PwnoQSCAk9hASwwTZgG/ciy7LV64w0mtH02X3/ytPWuu/zx/P89owophkj2ev7kT4j7dn12Xuva637vtd1UW/X8xCJ',
  'RCKRLz84PoJIJBKJAhCJRCKRKACRSCQSiQIQiUQikSgAkUgkEokCEIlEIpEoAJFIJBKJAhCJRCKRKACRSCQSiQIQiUQikSgAkUgkEokCEIlEIp',
  'EoAJFIJBKJAhCJRCKRKACRSCQSiQIQiUQikSgAkUgkEokCEIlEIpEoAJFIJBKJAhCJRCKRKACRSCQSiQIQiUQikSgAkUgkEokCEIlEIlEAIpFI',
  'JBIFIBKJRCJRACKRSCQSBSASiUQiUQAikUgkEgUgEolEIlEAIpFIJBIFIBKJRCJRACKRSCQSBSASiUQiUQAikUgkEgUgEolEIlEAIpFIJBIFIB',
  'KJRCJRACKRSCQSBSASiUQiUQAikUgkEgUgEolEIlEAIpFIJBIFIBKJRCJRACKRSCQSBSASiUQiUQAikUgkCkAkEolEogBEIpFIJApAJBKJRKIA',
  'RCKRSCQKQCQSiUSiAEQikUgkCkAkEolEogBEIpFIJApAJBKJRKIARCKRSCQKQCQSiUSiAEQikUgkCkAkEolEogBEIpFIJApAJBKJRKIARCKRSC',
  'QKQCQSiUSiAEQikUgkCkAkEolEogBEIpFIJApAJBKJRKIARCKRSCQKQCQSiUSiAEQikUgUgEgkEolEAYhEIpFIFIBIJBKJRAGIRCKRSBSASCQS',
  'iUQBiEQikUgUgEgkEolEAYhEIpFIFIBIJBKJRAGIRCKRSBSASCQSiUQBiEQikUgUgEgkEolEAYhEIpFIFIBIJBKJRAGIRCKRSBSASCQSiUQBiE',
  'QikUgUgEgkEolEAYhEIpFIFIBIJBKJRAGIRCKRSBSASCQSiQIQiUQikSgAkUgkEokCEIlEIpEoAJFIJBKJAhCJRCKRKACRSCQSiQIQiUQikSgA',
  'kUgkEokCEIlEIpEoAJFIJBKJAhCJRCKRKACRSCQSiQIQiUQikSgAkUgkEokCEIlEIpEoAJFIJBKJAhCJRCKRKACRSCQSiQIQiUQikSgAkUgkEo',
  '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'
].join('');
// END ICON_MASKABLE_512_PNG_BASE64
// BEGIN APPLE_TOUCH_ICON_PNG_BASE64
const APPLE_TOUCH_ICON_PNG_BASE64 = [
  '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'
].join('');
// END APPLE_TOUCH_ICON_PNG_BASE64
const EMBEDDED_STATIC_FILES = {
  'logo-ss-empreendimentos.png': Buffer.from(LOGO_SS_EMPREENDIMENTOS_PNG_BASE64, 'base64'),
  'banner-predio.jpg': Buffer.from(BANNER_PREDIO_JPG_BASE64, 'base64'),
  'icon-192.png': Buffer.from(ICON_192_PNG_BASE64, 'base64'),
  'icon-512.png': Buffer.from(ICON_512_PNG_BASE64, 'base64'),
  'icon-maskable-512.png': Buffer.from(ICON_MASKABLE_512_PNG_BASE64, 'base64'),
  'apple-touch-icon.png': Buffer.from(APPLE_TOUCH_ICON_PNG_BASE64, 'base64'),
};
const STATIC_FILES = {
  '/': { file: 'index.html', type: 'text/html; charset=utf-8', gzip: true },
  '/index.html': { file: 'index.html', type: 'text/html; charset=utf-8', gzip: true },
  /* Endereço direto da TV da empresa (2026-12-19): /tv serve o mesmo
   * shell do CRM; o app.js reconhece a rota e, já logado (ou logo
   * após o login), entra direto no Modo TV aprovado. Sem sessão,
   * login normal primeiro — nada de gamificação pública. */
  '/tv': { file: 'index.html', type: 'text/html; charset=utf-8', gzip: true },
  '/tv/': { file: 'index.html', type: 'text/html; charset=utf-8', gzip: true },
  '/app.js': { file: 'app.js', type: 'text/javascript; charset=utf-8', gzip: true },
  '/styles.css': { file: 'styles.css', type: 'text/css; charset=utf-8', gzip: true },
  '/banner-predio.jpg': { file: 'banner-predio.jpg', type: 'image/jpeg', gzip: false },
  // Logo nova do Flavio (2026-12-14): SS + CAPITAL PRIME
  // EMPREENDIMENTOS em PNG de fundo transparente, integrada à tela.
  '/logo-ss-empreendimentos.png': { file: 'logo-ss-empreendimentos.png', type: 'image/png', gzip: false },
  /* Ícones do PWA (símbolo SS sobre azul-marinho, embutidos acima).
   * Manifest/index referenciam com ?v=<hash>: cache longo immutable. */
  '/icon-192.png': { file: 'icon-192.png', type: 'image/png', gzip: false },
  '/icon-512.png': { file: 'icon-512.png', type: 'image/png', gzip: false },
  '/icon-maskable-512.png': { file: 'icon-maskable-512.png', type: 'image/png', gzip: false },
  '/apple-touch-icon.png': { file: 'apple-touch-icon.png', type: 'image/png', gzip: false },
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

/* ---- PWA (instalar na tela inicial, 2026-12-19) ----
 * Manifest e service worker são GERADOS aqui, com as versões
 * (?v=<hash>) dos assets atuais injetadas: publicar app.js novo
 * muda o sw.js sozinho, o navegador percebe a atualização e o
 * cache velho é limpo no activate — ninguém fica preso em versão
 * antiga. Nada de arquivo novo na publicação achatada (só texto
 * UTF-8): manifest/sw nascem do server.js e os ícones vão em
 * base64 embutidos, como logo/banner.
 * Segurança do SW: cache-first SÓ para estático versionado da
 * whitelist; navegação é network-first e NUNCA é cacheada (página
 * autenticada/tela do código não entram em cache); /api/,
 * /access-code e /health nem passam pelo SW (rede direto, sem
 * cache de dado, upload, foto ou documento). */
function buildPwaAssets(versions) {
  const v = (file) => (versions[file] ? `?v=${versions[file]}` : '');
  const manifest = {
    name: 'SS Capital Prime — CRM',
    short_name: 'CRM SS',
    id: '/',
    start_url: '/',
    scope: '/',
    display: 'standalone',
    lang: 'pt-BR',
    dir: 'ltr',
    description: 'CRM da SS Capital Prime Empreendimentos: leads, vendas, equipe e ranking.',
    categories: ['business', 'productivity'],
    theme_color: '#0a1428',
    background_color: '#0a1428',
    icons: [
      { src: `/icon-192.png${v('icon-192.png')}`, sizes: '192x192', type: 'image/png', purpose: 'any' },
      { src: `/icon-512.png${v('icon-512.png')}`, sizes: '512x512', type: 'image/png', purpose: 'any' },
      { src: `/icon-maskable-512.png${v('icon-maskable-512.png')}`, sizes: '512x512', type: 'image/png', purpose: 'maskable' },
    ],
    shortcuts: [
      {
        name: 'Modo TV', short_name: 'TV', url: '/tv',
        description: 'Abre direto no Modo TV: Dashboard do Ciclo, Top 3 e Corrida da Meta.',
        icons: [{ src: `/icon-192.png${v('icon-192.png')}`, sizes: '192x192', type: 'image/png' }],
      },
    ],
  };
  const precache = [
    `/app.js${v('app.js')}`, `/styles.css${v('styles.css')}`,
    `/logo-ss-empreendimentos.png${v('logo-ss-empreendimentos.png')}`,
    `/banner-predio.jpg${v('banner-predio.jpg')}`,
    `/icon-192.png${v('icon-192.png')}`, `/icon-512.png${v('icon-512.png')}`,
    `/icon-maskable-512.png${v('icon-maskable-512.png')}`,
    `/apple-touch-icon.png${v('apple-touch-icon.png')}`,
  ];
  const cacheName = 'crm-ss-static-' + crypto.createHash('sha256')
    .update(precache.join('|')).digest('hex').slice(0, 12);
  const staticPaths = [
    '/app.js', '/styles.css', '/logo-ss-empreendimentos.png', '/banner-predio.jpg',
    '/icon-192.png', '/icon-512.png', '/icon-maskable-512.png', '/apple-touch-icon.png',
    '/celebration-sale.mp3', '/celebration-goal.mp3',
    '/race-launch.mp3', '/race-start.mp3', '/race-pass.mp3',
  ];
  const sw = `'use strict';
/* Service worker do CRM SS Capital Prime (gerado pelo servidor).
   Cache-first SO para estatico versionado (?v=<hash>) da whitelist;
   navegacao network-first sem cachear pagina; /api/, codigo de
   acesso e health fora do SW. Publicar asset novo muda este
   arquivo, o cache novo assume (skipWaiting/clients.claim) e o
   velho e apagado no activate. */
var CACHE = ${JSON.stringify(cacheName)};
var PRECACHE = ${JSON.stringify(precache)};
var STATIC_PATHS = ${JSON.stringify(staticPaths)};
function cacheableStatic(request, response) {
  if (!response || !response.ok || response.type !== 'basic') return false;
  var type = response.headers.get('content-type') || '';
  /* Trava do codigo de acesso responde HTML 200 p/ qualquer rota:
     nunca guardar esse HTML como se fosse app.js/icone. */
  return type.indexOf('text/html') === -1;
}
self.addEventListener('install', function (event) {
  event.waitUntil(
    caches.open(CACHE).then(function (cache) {
      return Promise.all(PRECACHE.map(function (url) {
        return fetch(url, { credentials: 'same-origin' }).then(function (response) {
          if (cacheableStatic(null, response)) return cache.put(url, response);
          return undefined;
        }).catch(function () { return undefined; });
      }));
    }).then(function () { return self.skipWaiting(); })
  );
});
self.addEventListener('activate', function (event) {
  event.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(keys.map(function (key) {
        return key === CACHE ? undefined : caches.delete(key);
      }));
    }).then(function () { return self.clients.claim(); })
  );
});
self.addEventListener('fetch', function (event) {
  var request = event.request;
  if (request.method !== 'GET') return;
  var url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  /* Dado nunca entra em cache: API, documentos/fotos, codigo de
     acesso e health vao direto p/ a rede, sem passar pelo SW. */
  if (url.pathname.startsWith('/api/')
    || url.pathname === '/access-code'
    || url.pathname === '/health') return;
  if (request.mode === 'navigate') {
    /* Network-first e sem cachear a pagina (autenticada ou tela do
       codigo): online sempre mostra a versao atual; offline, aviso
       simples em vez de dado velho. */
    event.respondWith(fetch(request).catch(function () {
      return new Response(
        '<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8">'
        + '<meta name="viewport" content="width=device-width, initial-scale=1">'
        + '<title>CRM SS Capital Prime</title></head>'
        + '<body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0a1428;color:#fff;font-family:system-ui,sans-serif;text-align:center;padding:20px;box-sizing:border-box">'
        + '<main><h1 style="font-size:22px">Sem conex\\u00e3o no momento</h1>'
        + '<p style="color:#cbe1f5">Confira a internet do aparelho e tente de novo.</p>'
        + '<p><a href="/" style="color:#f2cf5c;font-weight:700">Tentar novamente</a></p></main></body></html>',
        { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
    }));
    return;
  }
  var version = url.searchParams.get('v') || '';
  if (STATIC_PATHS.indexOf(url.pathname) !== -1 && /^[0-9a-f]{12}$/.test(version)) {
    event.respondWith(
      caches.match(request).then(function (cached) {
        if (cached) return cached;
        return fetch(request).then(function (response) {
          if (cacheableStatic(request, response)) {
            var copy = response.clone();
            caches.open(CACHE).then(function (cache) { return cache.put(request, copy); });
          }
          return response;
        });
      })
    );
  }
  /* Manifest, sw.js e estatico sem versao: rede (HTTP cache/ETag). */
});
`;
  return {
    manifest: Buffer.from(JSON.stringify(manifest, null, 2) + '\n', 'utf8'),
    sw: Buffer.from(sw, 'utf8'),
  };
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
        /((?:href|src)=")(app\.js|styles\.css|banner-predio\.jpg|logo-ss-empreendimentos\.png|apple-touch-icon\.png|celebration-sale\.mp3|celebration-goal\.mp3|race-launch\.mp3|race-start\.mp3|race-pass\.mp3)(?:\?v=[^"]*)?(")/g,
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
  /* Manifest + service worker gerados com as versões atuais (ver
   * buildPwaAssets). Sem versão própria: servidos no-cache com ETag,
   * p/ atualização do PWA nunca ficar escondida em cache velho. */
  const pwa = buildPwaAssets(versions);
  for (const [routePath, spec, content] of [
    ['/manifest.webmanifest',
      { file: 'manifest.webmanifest', type: 'application/manifest+json; charset=utf-8', gzip: true },
      pwa.manifest],
    ['/sw.js',
      { file: 'sw.js', type: 'text/javascript; charset=utf-8', gzip: true },
      pwa.sw],
  ]) {
    staticAssets.set(routePath, {
      ...spec,
      content,
      gzipped: zlib.gzipSync(content, { level: 9 }),
      brotlied: zlib.brotliCompressSync(content, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 11 } }),
      etag: `"${crypto.createHash('sha256').update(content).digest('hex').slice(0, 32)}"`,
      version: null,
    });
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
  if (pathname === '/sw.js') headers['Service-Worker-Allowed'] = '/';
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
  const pontoFileMatch = (req.method === 'GET' || req.method === 'HEAD')
    && pathname.match(/^\/api\/ponto-reports\/([^/]+)\/file\.csv$/);
  if (pontoFileMatch) return servePontoReportFile(req, res, pontoFileMatch[1]);
  if (req.method === 'GET' && pathname === '/api/events') {
    return serveLiveEvents(req, res, url.searchParams);
  }
  const matched = routes.find((r) => r.method === req.method && r.regex.test(pathname));
  if (!matched) return sendJson(req, res, 404, { error: 'Esta página não foi encontrada.' });
  /* Integração ponto → CRM é servidor→servidor (sem Origin de
   * navegador): só ela pula a trava de mesma origem; quem
   * autentica é o segredo conferido na rota. */
  const isPontoIntegration = req.method === 'POST'
    && pathname === '/api/integracao/ponto-relatorio';
  if (!isPontoIntegration
    && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) assertSameOriginMutation(req);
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

/* Importado pelos testes (require), o servidor NÃO sobe nem toca no
   banco: só expõe as funções puras de data dos lembretes. Rodando
   direto (node server.js), comportamento igual ao de sempre. */
if (require.main !== module) {
  module.exports = {
    birthdayOccurrence, nextBirthday, secondSunday, commemorativeDates,
    upcomingReminders, premiacaoPeriod, premiacaoRanking,
  };
} else {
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
}
