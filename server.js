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
    settings: { companyName: COMPANY_NAME_DEFAULT, companyGoal: 5000000, trainingGoal: 500000 },
    administradoras: [{ id: uid(), name: 'Promove Consórcio', linear: false, awardPrimary: true }],
    users: [], sessions: [], sellers: [], teams: [],
    leads: [], sales: [], surveys: [], activities: [], documents: [],
    publications: [], publicationPauses: [], publicationGoalChanges: [],
    publicationBalanceAdjustments: [],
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
    /* Treinamentos (bônus de meta, 2026-12-28): progresso por vendedor
       e liberações por ciclo. Só quem bate a meta do ciclo acessa. */
    trainingProgress: [], trainingUnlocks: [], trainingSimulations: [],
    /* Roleta de premiação / caixa misteriosa (2026-12-29): prêmios
       secretos editáveis pelo gestor, giro sorteado no servidor e
       transmitido ao vivo p/ a TV. Exemplos iniciais editáveis. */
    roulette: defaultRoulette(),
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
      'publications', 'publicationPauses', 'publicationBalanceAdjustments',
      'rankNotifications', 'pontoReports', 'trainingProgress', 'trainingUnlocks', 'trainingSimulations']) {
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
      'publicationPauses', 'publicationBalanceAdjustments',
      'rankNotifications', 'pontoReports']) {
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
      ...(db.publicationPauses || []),
      ...(db.publicationBalanceAdjustments || [])]) {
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
      'publications', 'publicationPauses', 'publicationBalanceAdjustments',
      'pontoReports'].some((key) => Array.isArray(db[key]) && db[key].length > 0);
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
  if (!(Number(db.settings.trainingGoal) > 0)) db.settings.trainingGoal = 500000;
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
  db.roulette = normalizeRoulette(db.roulette);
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
/* Retirada manual do saldo pelo gestor (pedido do Flavio,
 * 2026-12-29): registro próprio, sem apagar lançamento nenhum.
 * Vale no dia em que foi feita: abate primeiro o saldo que vinha
 * de antes (a meta do dia cai na hora) e o restante, se houver,
 * abate o que faltou no próprio dia. */
const publicationAdjustmentsOf = (sellerId) => (db.publicationBalanceAdjustments || [])
  .filter((e) => e && e.sellerId === sellerId && isDateStr(e.date)
    && Number.isFinite(Number(e.amount)) && Number(e.amount) > 0);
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
  /* Pausa NÃO estende o início para trás (correção 2026-12-29):
   * pausar retroativamente um feriado anterior ao cadastro do
   * vendedor puxava o início da contagem p/ a data da pausa e
   * cobrava os dias úteis entre a pausa e o cadastro — o saldo
   * subia em vez de recalcular p/ baixo. Lançamento atrasado
   * estende (é número real daquele dia); pausa, não. */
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
  const adjustmentByDate = new Map();
  for (const adj of publicationAdjustmentsOf(seller.id)) {
    adjustmentByDate.set(adj.date,
      (adjustmentByDate.get(adj.date) || 0) + Math.round(Number(adj.amount)));
  }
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
    /* Retirada manual do dia: abate o saldo anterior primeiro
     * (meta do dia recalcula) e o resto abate a falta do dia. */
    const adjustment = adjustmentByDate.get(date) || 0;
    const appliedBefore = Math.min(adjustment, balance);
    balance -= appliedBefore;
    const goal = balance + base;
    const done = entry ? Math.max(0, Math.round(numOr(entry.total, 0))) : 0;
    const rawAfter = Math.max(0, goal - done);
    const appliedAfter = Math.min(adjustment - appliedBefore, rawAfter);
    const balanceAfter = rawAfter - appliedAfter;
    rows.push({
      date, workday, paused: !!pause, inactive,
      pauseReason: pause ? str(pause.reason) : '',
      base, goal, done,
      launched: !!entry, late: !!(entry && entry.late),
      missing: balanceAfter, excess: Math.max(0, done - goal),
      adjustment: appliedBefore + appliedAfter,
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
    balanceAdjustments: (db.publicationBalanceAdjustments || [])
      .filter((e) => visibleIds.has(e.sellerId))
      .slice().sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || ''))),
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


/* ---------- Treinamentos: bônus de quem bate a meta (2026-12-28) ----------
 * Regra do Flavio: só acessa a aba Treinamentos o vendedor que bater
 * a meta do ciclo (padrão R$ 500 mil, editável pelo gestor). O CRM
 * identifica sozinho pelas vendas APROVADAS (teste fora) do ciclo
 * encerrado e abre a aba; a liberação fica registrada e não fecha
 * de novo. Gestor sempre acessa e controla o progresso de todos.
 * Quem não bateu vê só a tela motivacional (quanto falta), sem
 * conteúdo. Nome vem do login (sellerId do usuário), sem escolha. */
const TRAINING_ITEM_IDS = new Set([
  ...Array.from({ length: 10 }, (_, i) => `vendas-${String(i + 1).padStart(2, '0')}`),
  ...Array.from({ length: 19 }, (_, i) => `oratoria-${String(i + 1).padStart(2, '0')}`),
  ...Array.from({ length: 12 }, (_, i) => `financas-${String(i + 1).padStart(2, '0')}`),
  ...Array.from({ length: 11 }, (_, i) => `video-${String(i + 1).padStart(2, '0')}`),
]);
const trainingGoal = () => (Number(db.settings.trainingGoal) > 0
  ? Number(db.settings.trainingGoal) : 500000);
function trainingTotal(sellerId, month) {
  return db.sales.filter((x) => x.sellerId === sellerId && x.status === 'aprovada'
    && !x.isTest && x.date && x.date.startsWith(month))
    .reduce((sum, x) => sum + numOr(x.value, 0), 0);
}
function trainingUnlockFor(sellerId) {
  if (!sellerId) return null;
  if (!Array.isArray(db.trainingUnlocks)) db.trainingUnlocks = [];
  let unlock = db.trainingUnlocks.find((u) => u.sellerId === sellerId);
  if (unlock) return unlock;
  const goal = trainingGoal();
  const prevMonth = shiftMonth(todaySP().slice(0, 7), -1);
  const prevTotal = trainingTotal(sellerId, prevMonth);
  if (prevTotal >= goal) {
    unlock = { id: uid(), sellerId, cycle: prevMonth, total: prevTotal, goal,
      unlockedAt: nowIso(), celebratedAt: null, manual: false };
    db.trainingUnlocks.push(unlock);
    saveDb();
    return unlock;
  }
  return null;
}
function trainingStatus(user) {
  const month = todaySP().slice(0, 7);
  const goal = trainingGoal();
  const gestor = user.role === 'gestor';
  /* Gestor sem vendedor vinculado treina no próprio nome (2026-12-28). */
  const sellerId = user.sellerId || (gestor ? 'gestor:' + user.id : null);
  const unlock = gestor ? { manual: false, gestor: true } : trainingUnlockFor(sellerId);
  const currentTotal = sellerId ? trainingTotal(sellerId, month) : 0;
  const progress = (db.trainingProgress || [])
    .filter((x) => gestor || x.sellerId === sellerId);
  const sims = (db.trainingSimulations || [])
    .filter((x) => x.done && (gestor || x.sellerId === sellerId))
    .slice(-30).map((x) => ({ id: x.id, sellerId: x.sellerId, persona: x.persona.name,
      segment: x.persona.segment, nota: x.verdict ? x.verdict.nota : null,
      fecharia: !!(x.verdict && x.verdict.fecharia), doneAt: x.doneAt }));
  const out = {
    goal, month, unlocked: !!unlock, unlock: unlock || null,
    sellerId, name: user.name, currentTotal,
    missing: Math.max(0, goal - currentTotal),
    progress, sims,
    simPersonas: SIM_PERSONAS.map((p) => ({ id: p.id, name: p.name, segment: p.segment,
      segmentLabel: SIM_SEG_LABEL[p.segment], bem: p.bem, local: p.local, level: p.level })),
  };
  if (gestor) {
    out.sellers = db.sellers.filter((x) => x.active !== false).map((seller) => {
      const u = trainingUnlockFor(seller.id);
      const mine = (db.trainingProgress || []).filter((x) => x.sellerId === seller.id);
      const scored = mine.filter((x) => Number(x.score) > 0);
      return {
        sellerId: seller.id, name: seller.name, unlocked: !!u,
        cycle: u ? u.cycle : null, manual: !!(u && u.manual),
        currentTotal: trainingTotal(seller.id, month),
        done: mine.length,
        vendas: mine.filter((x) => x.itemId.startsWith('vendas-')).length,
        oratoria: mine.filter((x) => x.itemId.startsWith('oratoria-')).length,
        financas: mine.filter((x) => x.itemId.startsWith('financas-')).length,
        videos: mine.filter((x) => x.itemId.startsWith('video-')).length,
        sims: (db.trainingSimulations || []).filter((x) => x.done && x.sellerId === seller.id).length,
        simAvg: (() => { const done = (db.trainingSimulations || []).filter((x) => x.done && x.sellerId === seller.id && x.verdict);
          return done.length ? Math.round(done.reduce((a, x) => a + x.verdict.nota, 0) / done.length * 10) / 10 : null; })(),
        avgScore: scored.length
          ? Math.round(scored.reduce((a, x) => a + Number(x.score), 0) / scored.length * 10) / 10 : null,
        lastAt: mine.map((x) => x.doneAt).sort().pop() || null,
        items: mine.map((x) => x.itemId),
      };
    });
  }
  return out;
}

/* ---------- Simulação de clientes (2026-12-28) ----------
 * Cliente simulado por regras/roteiro dentro do próprio CRM: sem
 * custo novo, sem serviço externo, sem chave de IA. Reage ao que o
 * vendedor escreveu/falou detectando acertos e erros do método SS. */
const SIM_PERSONAS = [
  { id: 'raimundo', name: 'Seu Raimundo', segment: 'imovel', bem: 'uma casa pra sair do aluguel', local: true, level: 2, dor: 'paga aluguel há 12 anos' },
  { id: 'maria', name: 'Dona Maria', segment: 'imovel', bem: 'uma casinha com quintal pros netos', local: true, level: 1, dor: 'mora de favor na casa da filha' },
  { id: 'joao-fora', name: 'João de fora', segment: 'imovel', bem: 'uma casa em Tucuruí pra voltar pra família', local: false, level: 2, dor: 'trabalha fora e quer voltar' },
  { id: 'carlos', name: 'Carlos do aplicativo', segment: 'carro', bem: 'um carro pra rodar no aplicativo', local: true, level: 2, dor: 'o carro atual vive na oficina' },
  { id: 'ana', name: 'Ana enfermeira', segment: 'carro', bem: 'um carro econômico pra ir ao hospital', local: true, level: 1, dor: 'depende de ônibus de madrugada' },
  { id: 'pedro-fora', name: 'Pedro da estrada', segment: 'carro', bem: 'uma caminhonete pra trabalhar', local: false, level: 3, dor: 'roda a região toda de carro emprestado' },
  { id: 'lucas', name: 'Lucas entregador', segment: 'moto', bem: 'uma moto nova pras entregas', local: true, level: 1, dor: 'a moto velha quebra toda semana' },
  { id: 'fernanda', name: 'Fernanda', segment: 'moto', bem: 'uma moto pra ir ao trabalho', local: true, level: 2, dor: 'gasta muito de mototáxi' },
  { id: 'roberto', name: 'Roberto', segment: 'moto', bem: 'uma moto maior pra viajar', local: false, level: 3, dor: 'quer trocar sem pagar juros' },
  { id: 'antonio', name: 'Seu Antônio', segment: 'pesados', bem: 'uma retroescavadeira pra pegar serviço', local: true, level: 3, dor: 'perde serviço por não ter máquina' },
  { id: 'marcos', name: 'Marcos do frete', segment: 'pesados', bem: 'um caminhão próprio', local: true, level: 2, dor: 'paga aluguel de caminhão todo mês' },
  { id: 'paulo-fora', name: 'Paulo da obra', segment: 'pesados', bem: 'uma escavadeira pra empresa', local: false, level: 3, dor: 'a obra não pode esperar' },
  { id: 'jose', name: 'Seu José do cacau', segment: 'rural', bem: 'terra pra plantar cacau', local: true, level: 2, dor: 'planta em terra arrendada' },
  { id: 'francisca', name: 'Dona Francisca', segment: 'rural', bem: 'um trator pra roça', local: true, level: 2, dor: 'depende de alugar trator na safra' },
  { id: 'emanuel', name: 'Emanuel', segment: 'rural', bem: 'mais terra pra crescer a produção', local: false, level: 3, dor: 'a produção travou por falta de área' },
];
const SIM_SEG_LABEL = { imovel: 'Imóvel', carro: 'Carro', moto: 'Moto', pesados: 'Pesados', rural: 'Rural' };
const simNorm = (s) => String(s || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
function simEvaluate(text, session) {
  const t = simNorm(text);
  const has = (...words) => words.some((w) => t.includes(w));
  const goods = [], bads = [];
  let score = 5;
  const add = (pts, label, good) => { score += pts; (good ? goods : bads).push(label); };
  if (has('imagem ilustrativa', 'foto ilustrativa', 'ilustrativa')) add(-3, 'falou "imagem ilustrativa" pro cliente — só a gente sabe disso', false);
  if (has('garanto', 'garantia de contemplacao', 'prometo', 'certeza que contempla', 'contempla em', 'data garantida')) add(-3, 'prometeu/garantiu contemplação — nunca damos garantia nem data', false);
  const consorcio = has('consorcio');
  if (consorcio && session.step <= 1) add(-3, 'falou consórcio de cara — o cliente esfria e vai embora; bem primeiro, meio no final', false);
  else if (consorcio) add(0.5, 'nomeou o meio na hora certa, depois do bem', true);
  if (has('sonho', 'imagina', 'imagine', 'sua casa', 'seu carro', 'sua moto', 'sua maquina', 'sua terra', 'sair do aluguel', 'conquista')) add(1.5, 'fez o cliente sonhar com o bem', true);
  if (has('entrada') && has('parcela')) add(1, 'levantamento: entrada e parcela que cabe', true);
  if (has('aluguel') && has('decide', 'decisor', 'casado', 'esposa', 'marido', 'sozinho')) add(1, 'levantamento completo: aluguel e quem decide', true);
  if (has('credito primeiro', 'primeiro o credito', 'primeiro verificamos', 'liberado no seu nome', 'liberar no seu nome', 'algo liberado', 'verificar seu credito', 'verificamos seu credito')) add(2, 'crédito primeiro, antes de visitar/ver o bem', true);
  if (has('corretor', 'parceiro', 'parceria')) add(1, 'bem real com parceiro, visita com algo liberado', true);
  if (has('supermercado', 'carrinho', 'caixa')) add(1.5, 'analogia do supermercado', true);
  if (has('antecipacao de compra')) add(2, 'antecipação de compra valorizada', true);
  if (has('lance da empresa', 'lance por parte da empresa', 'empresa entra com')) add(1, 'lance por parte da empresa', true);
  if (has('grupo em andamento', 'grupos em andamento', 'grupo consolidado', 'grupos consolidados', 'contemplando')) add(1, 'grupo em andamento consolidado, não é consórcio convencional', true);
  const pessoa = session.persona;
  if (has('whatsapp', 'por mensagem', 'mando tudo', 'te passo tudo aqui', 'resolve tudo pelo celular')) add(-2.5, 'entregando tudo por mensagem — venda de impacto é na baia', false);
  if ((has('videochamada', 'video chamada', 'online')) && pessoa.local) add(-2, 'ofereceu online pra cliente da cidade — ele vem à empresa', false);
  if ((has('videochamada', 'video chamada')) && !pessoa.local) add(1.5, 'videochamada pra cliente de fora, certo', true);
  if (has('baia', 'vem a empresa', 'vir a empresa', 'vem aqui', 'presencial', 'dois horarios', 'amanha as', 'hoje as')) add(pessoa.local ? 1.5 : 0.5, 'conduziu pro fechamento com horário', true);
  if (has('indicacao', 'indicar')) add(0.5, 'pediu indicação', true);
  if (text.trim().length < 40) add(-1.5, 'fala muito curta — cliente precisa sentir a solução', false);
  score = Math.max(1, Math.min(10, Math.round(score * 10) / 10));
  return { score, goods, bads };
}
function simClientReply(session, ev) {
  const p = session.persona;
  const verBem = p.segment === 'imovel' ? 'quero visitar a casa primeiro, ver onde fica'
    : p.segment === 'rural' ? 'quero ver a terra primeiro'
    : 'quero ver e testar primeiro, antes de qualquer coisa';
  if (ev.bads.some((b) => b.includes('imagem ilustrativa')))
    return 'Como assim ilustrativa? Então a casa do anúncio não existe? Aí eu já fico com o pé atrás...';
  if (ev.bads.some((b) => b.includes('garantiu')))
    return 'Garantia mesmo? Outro vendedor me prometeu e não cumpriu. Quero ver isso por escrito.';
  if (ev.bads.some((b) => b.includes('consórcio de cara')))
    return 'Consórcio? Ah não, consórcio eu não quero não. Paga, paga e só pega no final. Acho que vou deixar pra depois.';
  if (ev.bads.some((b) => b.includes('mensagem')) || ev.bads.some((b) => b.includes('online pra cliente')))
    return 'Por mensagem é mais fácil pra mim mesmo... me manda os valores aí que eu penso.';
  const steps = [
    `Entendi... mas eu ${verBem}. Como é que funciona isso aí?`,
    'E quanto eu preciso ter de entrada? Parcela eu consigo pagar, mas entrada grande eu não tenho.',
    'Tá, e isso aí é o quê exatamente? Como é que eu consigo comprar desse jeito?',
    'Preciso falar com minha esposa antes de decidir qualquer coisa, viu?',
    p.local ? 'Se for pra ir aí na empresa, que dia e que horas seria?' : 'Como eu moro fora, dá pra resolver por videochamada?',
  ];
  return steps[Math.min(session.step, steps.length - 1)];
}
function simVerdict(session) {
  const scores = session.scores;
  const avg = scores.length ? scores.reduce((a, b) => a + b, 0) / scores.length : 0;
  const nota = Math.max(0, Math.min(10, Math.round((avg * 0.7 + session.temp / 10 * 0.3) * 10) / 10));
  const fecharia = nota >= 7;
  const goods = [...new Set(session.goods)], bads = [...new Set(session.bads)];
  return {
    nota, fecharia,
    fala: fecharia
      ? `Eu fecharia contigo. Você me fez enxergar ${session.persona.bem} e me mostrou o caminho sem me enrolar.`
      : 'Eu não fecharia contigo dessa vez. Não senti segurança no caminho pra comprar meu bem.',
    convenceu: goods.slice(0, 4), travou: bads.slice(0, 4),
    faltou: fecharia ? 'Manter esse ritmo e pedir a indicação no fechamento.'
      : 'Bem primeiro, crédito antes de visitar, antecipação de compra valorizada e conduzir pro fechamento — sem promessa de contemplação.',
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


/* ---------- Roleta de premiação / caixa misteriosa (2026-12-29) ----------
 * Pedido do Flavio: roleta na aba Premiação (só gestor) e como tela
 * da TV depois do Ranking de Publicações. O gestor gira no notebook
 * e o giro aparece ao vivo na TV: o servidor sorteia o prêmio ANTES,
 * grava início/duração e transmite (SSE + consulta da TV); cada tela
 * anima o mesmo tempo de giro sincronizada pelo relógio do servidor.
 * Caixa misteriosa: a TV NUNCA recebe a lista de prêmios secretos nem
 * o prêmio sorteado antes da revelação — só o índice da fatia (sem a
 * lista, o índice não revela nada) p/ a roleta parar no lugar certo.
 * O prêmio só trafega p/ a TV depois do instante da revelação. */
const ROULETTE_GOAL = 350000;
/* Motivo da premiação editável pelo gestor (Flavio, 2026-12-29):
 * melhor do ciclo (padrão, meta de R$ 350 mil), melhor da semana,
 * vendedor destaque etc. Quem escolhe motivo e quem gira é a
 * gestão — nenhuma qualificação automática. */
const ROULETTE_DEFAULT_REASON = 'Melhor vendedor do ciclo';
/* Tempo de giro editável pelo gestor (Flavio, 2026-12-30: "Eu
 * quero editar quanto tempo roda a roleta"): padrão 20 s, de 5 a
 * 60 s. O tempo escolhido fica na configuração e cada giro grava
 * a sua duração — notebook e TV animam o mesmo tempo. */
const ROULETTE_DEFAULT_DURATION_MS = 20000;
const ROULETTE_DURATION_MS = ROULETTE_DEFAULT_DURATION_MS;
const ROULETTE_MIN_DURATION_MS = 5000;
const ROULETTE_MAX_DURATION_MS = 60000;
function normalizeRouletteDurationMs(value) {
  const ms = Number(value);
  if (!Number.isFinite(ms)) return ROULETTE_DEFAULT_DURATION_MS;
  return Math.max(ROULETTE_MIN_DURATION_MS,
    Math.min(ROULETTE_MAX_DURATION_MS, Math.round(ms / 1000) * 1000));
}
const ROULETTE_COUNTDOWN_MS = 4000;
const ROULETTE_REVEAL_DELAY_MS = 1800;
/* Presença do gestor na roleta (Flavio, 2026-12-29): enquanto ele
 * está na aba Premiação mexendo/editando, a TV segura na tela da
 * roleta em vez de voltar ao rodízio. O notebook manda um sinal de
 * vida a cada 10 s só enquanto houve atividade recente (o cliente
 * para de mandar após ~2 min sem mexer); cada sinal vale 75 s aqui
 * (folga p/ aba em segundo plano com timer estrangulado). Sair da
 * aba avisa na hora. Sem sinal, a presença expira sozinha e a TV
 * volta ao rodízio — nunca trava p/ sempre com a aba esquecida.
 * Estado só em memória: presença não é dado, não vai p/ o banco. */
const ROULETTE_PRESENCE_TTL_MS = 75000;
const roulettePresence = new Map(); /* chave gestor+aba -> expira em (ms) */
function rouletteManagerActiveUntil(now = Date.now()) {
  let until = 0;
  for (const [key, expiresAt] of roulettePresence) {
    if (expiresAt <= now) roulettePresence.delete(key);
    else if (expiresAt > until) until = expiresAt;
  }
  return until;
}
function touchRoulettePresence(key, now = Date.now()) {
  const wasActive = rouletteManagerActiveUntil(now) > now;
  roulettePresence.set(key, now + ROULETTE_PRESENCE_TTL_MS);
  return !wasActive; /* true = acabou de ativar (vale avisar a TV) */
}
function clearRoulettePresence(key, now = Date.now()) {
  roulettePresence.delete(key);
  return rouletteManagerActiveUntil(now) <= now; /* true = ninguém mais usando */
}
const ROULETTE_DEFAULT_PRIZES = [
  'Vale de R$ 100 no Pix', 'Almoço por conta da casa',
  'Vale de R$ 50 imediato no Pix', 'Folga premiada',
  'Jantar para dois', 'Vale-presente',
  'R$ 300 no Pix', 'Prêmio surpresa da SS',
];
function defaultRoulette() {
  return {
    prizes: ROULETTE_DEFAULT_PRIZES.slice(), spinnerName: '',
    reason: ROULETTE_DEFAULT_REASON,
    durationMs: ROULETTE_DEFAULT_DURATION_MS,
    goal: ROULETTE_GOAL, seq: 0, spin: null, history: [],
  };
}
function normalizeRoulette(raw) {
  const base = defaultRoulette();
  if (!raw || typeof raw !== 'object') return base;
  const prizes = Array.isArray(raw.prizes)
    ? raw.prizes.map((x) => str(x).slice(0, 80)).filter(Boolean).slice(0, 16)
    : [];
  return {
    prizes: prizes.length >= 4 ? prizes : base.prizes,
    spinnerName: str(raw.spinnerName).slice(0, 80),
    reason: str(raw.reason).slice(0, 100) || ROULETTE_DEFAULT_REASON,
    durationMs: normalizeRouletteDurationMs(raw.durationMs),
    goal: ROULETTE_GOAL,
    seq: Number.isInteger(raw.seq) && raw.seq > 0 ? raw.seq : 0,
    spin: raw.spin && typeof raw.spin === 'object' ? raw.spin : null,
    history: Array.isArray(raw.history) ? raw.history.slice(-50) : [],
  };
}
function rouletteState() {
  db.roulette = normalizeRoulette(db.roulette);
  return db.roulette;
}
function rouletteBusyUntil(spin) {
  if (!spin) return 0;
  return Number(spin.revealAt || 0) + 1000;
}
function roulettePublicSpin(spin, now = Date.now()) {
  if (!spin) return null;
  const revealed = now >= Number(spin.revealAt || 0);
  return {
    id: spin.id, seq: spin.seq, spinnerName: spin.spinnerName || '',
    reason: spin.reason || ROULETTE_DEFAULT_REASON,
    sliceCount: spin.sliceCount, prizeIndex: spin.prizeIndex,
    landingOffset: spin.landingOffset || 0,
    startedAt: spin.startedAt, durationMs: spin.durationMs,
    revealAt: spin.revealAt,
    prize: revealed ? spin.prize : null,
  };
}
function roulettePublicState(now = Date.now()) {
  const r = rouletteState();
  const managerActiveUntil = rouletteManagerActiveUntil(now);
  return {
    serverNow: now, goal: r.goal, spinnerName: r.spinnerName,
    reason: r.reason, durationMs: r.durationMs,
    durationSec: Math.round(r.durationMs / 1000),
    sliceCount: r.prizes.length,
    /* Gestor usando a roleta agora: a TV segura nesta tela. */
    managerActive: managerActiveUntil > now, managerActiveUntil,
    spin: roulettePublicSpin(r.spin, now),
  };
}
function rouletteManagerState(now = Date.now()) {
  const r = rouletteState();
  const managerActiveUntil = rouletteManagerActiveUntil(now);
  return {
    serverNow: now, goal: r.goal, spinnerName: r.spinnerName,
    reason: r.reason, durationMs: r.durationMs,
    durationSec: Math.round(r.durationMs / 1000),
    managerActive: managerActiveUntil > now, managerActiveUntil,
    prizes: r.prizes.slice(), sliceCount: r.prizes.length,
    spin: roulettePublicSpin(r.spin, now),
    history: r.history.slice(-20).reverse().map((h) => ({
      id: h.id, seq: h.seq, spinnerName: h.spinnerName || '',
      reason: h.reason || ROULETTE_DEFAULT_REASON,
      prize: now >= Number(h.revealAt || 0) ? h.prize : null,
      startedAt: h.startedAt, revealAt: h.revealAt,
      byName: h.byName || '',
    })),
  };
}
function broadcastRoulette(originTab) {
  const frame = `event: roulette\ndata: ${JSON.stringify(roulettePublicState())}\n\n`;
  for (const client of [...liveClients]) {
    if (originTab && client.tab === originTab) continue;
    try { client.res.write(frame); } catch { liveClients.delete(client); }
  }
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


/* Roleta de premiação: configuração e giro SÓ do gestor. A TV usa a
 * rota pública da roleta (qualquer login, igual às outras telas da
 * TV), que não entrega prêmios secretos nem o prêmio antes da hora. */
route('GET', '/api/roulette', (req) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'],
    'A roleta de premiação é só do gestor. Administrativo e vendedor não têm acesso.');
  return rouletteManagerState();
});
route('GET', '/api/roulette/tv', (req) => {
  requireUser(req);
  return roulettePublicState();
});
/* Sinal de vida do gestor na aba Premiação: segura a TV na tela da
 * roleta enquanto ele usa; sair da aba (active:false) ou parar de
 * mandar (inatividade) devolve a TV ao rodízio normal. */
route('POST', '/api/roulette/presence', (req, res, body) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'],
    'A roleta de premiação é só do gestor. Administrativo e vendedor não têm acesso.');
  /* sendBeacon ao fechar a aba não manda o cabeçalho: a aba vai no corpo. */
  const key = user.id + '|' + (originTabOf(req) || str(body && body.tab).slice(0, 80));
  if (body && body.active === false) {
    if (clearRoulettePresence(key)) broadcastRoulette(originTabOf(req));
  } else if (touchRoulettePresence(key)) {
    broadcastRoulette(originTabOf(req)); /* TV pula p/ a roleta já */
  }
  return roulettePublicState();
});
route('PUT', '/api/roulette/config', (req, res, body) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'],
    'A roleta de premiação é só do gestor. Administrativo e vendedor não têm acesso.');
  const r = rouletteState();
  if (Date.now() < rouletteBusyUntil(r.spin)) {
    throw new HttpError(409, 'A roleta está girando. Espere a caixa abrir para mudar os prêmios.');
  }
  const prizes = Array.isArray(body.prizes)
    ? body.prizes.map((x) => str(x).slice(0, 80)) : [];
  if (prizes.length < 4 || prizes.length > 16 || prizes.some((x) => !x)) {
    throw bad('A roleta precisa de 4 a 16 prêmios secretos, todos preenchidos.');
  }
  /* Tempo de giro editável (5 a 60 s): aceita durationSec (tela)
   * ou durationMs; sem o campo, mantém o tempo já salvo. */
  let durationMs = r.durationMs;
  if (body.durationSec != null || body.durationMs != null) {
    const sec = body.durationSec != null
      ? Number(body.durationSec) : Number(body.durationMs) / 1000;
    if (!Number.isFinite(sec) || sec < ROULETTE_MIN_DURATION_MS / 1000
        || sec > ROULETTE_MAX_DURATION_MS / 1000) {
      throw bad('O tempo de giro da roleta precisa ficar entre 5 e 60 segundos.');
    }
    durationMs = normalizeRouletteDurationMs(sec * 1000);
  }
  r.prizes = prizes;
  r.spinnerName = str(body.spinnerName).slice(0, 80);
  r.reason = str(body.reason).slice(0, 100) || ROULETTE_DEFAULT_REASON;
  r.durationMs = durationMs;
  saveDb();
  touchRoulettePresence(user.id + '|' + originTabOf(req));
  audit('roulette.config', user, {
    sliceCount: prizes.length, spinnerName: r.spinnerName, reason: r.reason,
    durationMs: r.durationMs, durationSec: Math.round(r.durationMs / 1000),
  });
  broadcastRoulette(originTabOf(req));
  return rouletteManagerState();
});
route('POST', '/api/roulette/spin', (req, res, body) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'],
    'A roleta de premiação é só do gestor. Administrativo e vendedor não têm acesso.');
  const r = rouletteState();
  const now = Date.now();
  if (now < rouletteBusyUntil(r.spin)) {
    throw new HttpError(409, 'A roleta já está girando. Espere a caixa abrir.');
  }
  const spinnerName = str(body.spinnerName).slice(0, 80) || r.spinnerName;
  const reason = str(body.reason).slice(0, 100) || r.reason
    || ROULETTE_DEFAULT_REASON;
  r.spinnerName = spinnerName;
  r.reason = reason;
  r.seq += 1;
  const prizeIndex = crypto.randomInt(r.prizes.length);
  const startedAt = now + ROULETTE_COUNTDOWN_MS;
  /* O giro grava o tempo configurado pelo gestor: notebook e TV
   * leem durationMs do próprio giro e animam sincronizados. */
  const durationMs = normalizeRouletteDurationMs(r.durationMs);
  const spin = {
    id: uid(), seq: r.seq, spinnerName, reason,
    sliceCount: r.prizes.length, prizeIndex,
    prize: r.prizes[prizeIndex],
    landingOffset: Math.round((crypto.randomInt(-28, 29) / 100) * 100) / 100,
    startedAt, durationMs,
    revealAt: startedAt + durationMs + ROULETTE_REVEAL_DELAY_MS,
    byUserId: user.id, byName: user.name, createdAt: nowIso(),
  };
  r.spin = spin;
  r.history.push({ ...spin });
  if (r.history.length > 50) r.history = r.history.slice(-50);
  saveDb();
  touchRoulettePresence(user.id + '|' + originTabOf(req));
  audit('roulette.spin', user, {
    seq: spin.seq, spinnerName, reason, prizeIndex, sliceCount: spin.sliceCount,
    durationMs,
  });
  broadcastRoulette(originTabOf(req));
  return rouletteManagerState(now);
});
/* Apagar o histórico de giros (Flavio, 2026-12-29): limpa só a
 * lista "Últimos giros" (ex.: giros de teste). Prêmios secretos,
 * fatias, motivo, quem gira e um giro em andamento ficam intactos —
 * o giro atual mora em r.spin, fora do histórico. Auditado. */
route('DELETE', '/api/roulette/history', (req) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'],
    'A roleta de premiação é só do gestor. Administrativo e vendedor não têm acesso.');
  const r = rouletteState();
  const cleared = r.history.length;
  r.history = [];
  saveDb();
  touchRoulettePresence(user.id + '|' + originTabOf(req));
  audit('roulette.history.clear', user, { cleared });
  return rouletteManagerState();
});


/* Treinamentos (bônus de meta): status sob demanda ao abrir a aba. */
route('GET', '/api/training', (req) => {
  const user = requireUser(req);
  if (user.role === 'administrativo') {
    throw new HttpError(403, 'Treinamentos são bônus do vendedor que bate a meta; administrativo não acessa.');
  }
  return trainingStatus(user);
});
route('POST', '/api/training/progress', (req, res, body) => {
  const user = requireUser(req);
  const status = trainingStatus(user);
  if (!status.unlocked) throw new HttpError(403, 'Treinamento travado: bata a meta do ciclo para liberar.');
  const sellerId = user.sellerId
    || (user.role === 'gestor' ? (str(body.sellerId) || 'gestor:' + user.id) : '');
  if (!sellerId || !(db.sellers.some((x) => x.id === sellerId)
    || sellerId === 'gestor:' + user.id)) {
    throw bad('Vendedor não identificado pelo login.');
  }
  const itemId = str(body.itemId);
  if (!TRAINING_ITEM_IDS.has(itemId) && !/^desafio-\d{4}-\d{2}-\d{2}$/.test(itemId)) {
    throw bad('Etapa de treinamento inválida.');
  }
  const score = body.score === undefined || body.score === null ? null
    : Math.max(0, Math.min(10, num(body.score) || 0));
  if (!Array.isArray(db.trainingProgress)) db.trainingProgress = [];
  let row = db.trainingProgress.find((x) => x.sellerId === sellerId && x.itemId === itemId);
  if (!row) {
    row = { id: uid(), sellerId, itemId, score, doneAt: nowIso() };
    db.trainingProgress.push(row);
  } else {
    if (score !== null && (row.score === null || score > row.score)) row.score = score;
    row.doneAt = nowIso();
  }
  saveDb();
  audit('training.progress', user, { sellerId, itemId, score: row.score });
  return { ok: true, progress: row };
});
route('POST', '/api/training/celebrate', (req) => {
  const user = requireUser(req);
  const unlock = user.sellerId ? trainingUnlockFor(user.sellerId) : null;
  if (unlock && !unlock.celebratedAt) {
    unlock.celebratedAt = nowIso();
    saveDb();
  }
  return { ok: true };
});

route('POST', '/api/training/sim/start', (req, res, body) => {
  const user = requireUser(req);
  const status = trainingStatus(user);
  if (!status.unlocked) throw new HttpError(403, 'Treinamento travado: bata a meta do ciclo para liberar.');
  const sellerId = user.sellerId
    || (user.role === 'gestor' ? (str(body.sellerId) || 'gestor:' + user.id) : '');
  if (!sellerId || !(db.sellers.some((x) => x.id === sellerId)
    || sellerId === 'gestor:' + user.id)) throw bad('Vendedor não identificado pelo login.');
  let persona = SIM_PERSONAS.find((p) => p.id === str(body.personaId));
  if (!persona) persona = SIM_PERSONAS[Math.floor(Math.random() * SIM_PERSONAS.length)];
  if (!Array.isArray(db.trainingSimulations)) db.trainingSimulations = [];
  const session = { id: uid(), sellerId, persona, step: 0,
    temp: 55 - persona.level * 5, scores: [], goods: [], bads: [],
    history: [], done: false, verdict: null, startedAt: nowIso(), doneAt: null };
  db.trainingSimulations.push(session);
  saveDb();
  const abertura = `Oi, eu vi o anúncio e quero ${persona.bem}. Eu ${persona.dor}. Como é que funciona?`;
  session.history.push({ who: 'cliente', text: abertura });
  return { sessionId: session.id, persona: { id: persona.id, name: persona.name,
    segment: persona.segment, segmentLabel: SIM_SEG_LABEL[persona.segment],
    bem: persona.bem, local: persona.local, level: persona.level },
    canal: persona.local ? 'Baia presencial (cliente da cidade)' : 'Videochamada (cliente de fora)',
    temp: session.temp, abertura };
});
route('POST', '/api/training/sim/reply', (req, res, body) => {
  const user = requireUser(req);
  const status = trainingStatus(user);
  if (!status.unlocked) throw new HttpError(403, 'Treinamento travado: bata a meta do ciclo para liberar.');
  const text = str(body.text).trim();
  if (!text) throw bad('Escreva ou dite sua fala pro cliente.');
  if (text.length > 3000) throw bad('Fala passou de 3.000 caracteres. Resume e manda de novo.');
  const session = (db.trainingSimulations || []).find((x) => x.id === str(body.sessionId) && !x.done);
  if (!session) throw bad('Reunião não encontrada. Comece uma nova simulação.');
  if (user.role !== 'gestor' && session.sellerId !== user.sellerId) throw bad('Reunião de outro vendedor.');
  const ev = simEvaluate(text, session);
  session.scores.push(ev.score);
  session.goods.push(...ev.goods); session.bads.push(...ev.bads);
  session.temp = Math.max(0, Math.min(100, session.temp + Math.round((ev.score - 5) * 6)));
  session.history.push({ who: 'vendedor', text: text.slice(0, 500), score: ev.score });
  const reply = simClientReply(session, ev);
  session.step += 1;
  const done = session.step >= 5;
  let verdict = null;
  if (done) {
    session.done = true; session.doneAt = nowIso();
    verdict = simVerdict(session); session.verdict = verdict;
    audit('training.sim_done', user, { sellerId: session.sellerId, persona: session.persona.id, nota: verdict.nota });
  } else {
    session.history.push({ who: 'cliente', text: reply });
  }
  saveDb();
  return { score: ev.score, goods: ev.goods, bads: ev.bads, temp: session.temp,
    cliente: done ? null : reply, done, verdict, step: session.step, totalSteps: 5 };
});
route('PUT', '/api/training/goal', (req, res, body) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor edita a meta que libera os Treinamentos.');
  const goal = numField(body.goal, 'Meta dos Treinamentos');
  if (!(goal > 0)) throw bad('Informe a meta que libera os Treinamentos.');
  db.settings.trainingGoal = goal;
  saveDb();
  audit('training.goal_changed', user, { goal });
  return { ok: true, goal };
});
route('POST', '/api/training/unlock', (req, res, body) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor libera Treinamentos manualmente.');
  const sellerId = str(body.sellerId);
  if (!db.sellers.some((x) => x.id === sellerId)) throw bad('Vendedor não encontrado.');
  if (!Array.isArray(db.trainingUnlocks)) db.trainingUnlocks = [];
  if (body.unlocked) {
    if (!db.trainingUnlocks.some((u) => u.sellerId === sellerId)) {
      db.trainingUnlocks.push({ id: uid(), sellerId, cycle: todaySP().slice(0, 7),
        total: trainingTotal(sellerId, todaySP().slice(0, 7)), goal: trainingGoal(),
        unlockedAt: nowIso(), celebratedAt: null, manual: true });
    }
  } else {
    db.trainingUnlocks = db.trainingUnlocks.filter((u) => !(u.sellerId === sellerId && u.manual));
  }
  saveDb();
  audit('training.unlock_changed', user, { sellerId, unlocked: !!body.unlocked });
  return { ok: true };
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
/* Pausa da meta (só gestor): um vendedor ou, com allSellers, toda a
 * equipe ativa de uma vez (feriado — pedido do Flavio em
 * 2026-12-29, depois de pausar o Natal vendedor por vendedor sem
 * ver o recálculo). A resposta traz o saldo recalculado na hora
 * p/ a tela mostrar o efeito; pausa anterior ao início da
 * contagem daquele vendedor não gera nem tira saldo, e a
 * mensagem diz isso em vez de fingir recálculo. */
route('POST', '/api/publications/pause', (req, res, body) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor pausa a meta de publicações (folga, férias ou atestado).');
  const date = str(body.date) || todaySP();
  if (!isDateStr(date)) throw bad('Data da pausa inválida.');
  if (date > addDays(todaySP(), 366)) throw bad('Pausa muito distante. Confira a data.');
  if (date < addDays(todaySP(), -366)) throw bad('Pausa muito antiga. Confira a data.');
  const reason = capStr(body.reason, 200, 'Motivo da pausa') || 'Folga/férias/atestado';
  if (!Array.isArray(db.publicationPauses)) db.publicationPauses = [];
  const targets = body.allSellers === true
    ? db.sellers.filter((s) => s.active !== false)
    : [findOr404(db.sellers, str(body.sellerId), 'Vendedor')];
  if (!targets.length) throw bad('Nenhum vendedor ativo para pausar.');
  const today = todaySP();
  const pauses = []; const results = []; let skipped = 0;
  for (const seller of targets) {
    if (db.publicationPauses.some((x) => x.sellerId === seller.id && x.date === date)) {
      skipped += 1; continue;
    }
    const beforeStart = date < publicationStartDate(seller);
    const pause = {
      id: uid(), sellerId: seller.id, sellerName: seller.name, date, reason,
      createdByUserId: user.id, createdByName: user.name, createdAt: nowIso(),
    };
    db.publicationPauses.push(pause);
    pauses.push(pause);
    const summary = publicationSummaryRow(seller, today);
    results.push({
      sellerId: seller.id, name: seller.name, beforeStart,
      balance: summary.balance, todayGoal: summary.todayGoal,
      nextGoal: summary.nextGoal,
    });
  }
  if (!pauses.length) {
    throw new HttpError(409, body.allSellers === true
      ? 'Este dia já está pausado para todos os vendedores ativos.'
      : 'Este dia já está pausado para este vendedor.');
  }
  saveDb();
  for (const pause of pauses) {
    audit('publication.paused', user, { pauseId: pause.id, sellerId: pause.sellerId, date });
  }
  if (body.allSellers !== true) {
    const r = results[0];
    const message = r.beforeStart
      ? `${r.name}: esse dia é anterior ao início da contagem dele, então não gerava saldo. Saldo devedor continua ${r.balance} · meta de hoje ${r.todayGoal}.`
      : `Dia pausado para ${r.name}. Saldo devedor agora: ${r.balance} · meta de hoje: ${r.todayGoal}.`;
    return { status: 201, body: { ...pauses[0], ...r, message } };
  }
  const message = `Dia pausado para ${pauses.length} vendedor(es)`
    + (skipped ? ` (${skipped} já estava(m) pausado(s))` : '')
    + '. Saldo de cada um recalculado na hora.';
  return {
    status: 201,
    body: { pauses, pausedCount: pauses.length, skippedCount: skipped, results, message },
  };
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
  const seller = db.sellers.find((s) => s.id === pause.sellerId);
  const summary = seller ? publicationSummaryRow(seller, todaySP()) : null;
  return {
    ok: true,
    balance: summary ? summary.balance : null,
    todayGoal: summary ? summary.todayGoal : null,
    message: summary
      ? `Pausa desfeita. Saldo devedor de ${seller.name} agora: ${summary.balance} · meta de hoje: ${summary.todayGoal}.`
      : 'Pausa desfeita. Saldo recalculado.',
  };
});


/* Retirar o saldo devedor manualmente (só gestor, pedido do
 * Flavio em 2026-12-29): zera o saldo atual do vendedor escolhido
 * sem apagar lançamento nenhum — fica o registro do ajuste e a
 * auditoria (quem retirou, de quem, quanto, quando). Desfazer
 * devolve o saldo, também auditado. */
route('POST', '/api/publications/balance-zero', (req, res, body) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor retira o saldo devedor de publicações.');
  const seller = findOr404(db.sellers, str(body.sellerId), 'Vendedor');
  const today = todaySP();
  const before = publicationSummaryRow(seller, today);
  const amount = before.balance;
  if (!(amount > 0)) {
    throw new HttpError(409, `O saldo devedor de ${seller.name} já está zerado.`);
  }
  if (!Array.isArray(db.publicationBalanceAdjustments)) {
    db.publicationBalanceAdjustments = [];
  }
  const adjustment = {
    id: uid(), sellerId: seller.id, sellerName: seller.name,
    amount, date: today,
    reason: capStr(body.reason, 200, 'Motivo da retirada') || 'Retirada manual do gestor',
    createdByUserId: user.id, createdByName: user.name, createdAt: nowIso(),
  };
  db.publicationBalanceAdjustments.push(adjustment);
  saveDb();
  audit('publication.balance_zeroed', user, {
    adjustmentId: adjustment.id, sellerId: seller.id, amount, date: today,
  });
  const after = publicationSummaryRow(seller, today);
  return {
    status: 201,
    body: {
      adjustment, amount, balanceBefore: amount,
      balance: after.balance, todayGoal: after.todayGoal,
      nextGoal: after.nextGoal,
      message: `Saldo de ${seller.name} retirado: ${amount}. `
        + `Saldo devedor agora: ${after.balance} · meta de hoje: ${after.todayGoal}.`,
    },
  };
});
route('DELETE', '/api/publications/balance-adjustment/:id', (req, res, body, params) => {
  const user = requireUser(req);
  requireRole(user, ['gestor'], 'Só o gestor desfaz a retirada de saldo de publicações.');
  const adjustment = findOr404(
    db.publicationBalanceAdjustments || [], params.id, 'Retirada de saldo');
  db.publicationBalanceAdjustments = db.publicationBalanceAdjustments
    .filter((x) => x.id !== adjustment.id);
  saveDb();
  audit('publication.balance_zero_removed', user, {
    adjustmentId: adjustment.id, sellerId: adjustment.sellerId,
    amount: adjustment.amount, date: adjustment.date,
  });
  const seller = db.sellers.find((s) => s.id === adjustment.sellerId);
  const summary = seller ? publicationSummaryRow(seller, todaySP()) : null;
  return {
    ok: true,
    balance: summary ? summary.balance : null,
    todayGoal: summary ? summary.todayGoal : null,
    message: summary
      ? `Retirada desfeita. Saldo devedor de ${seller.name} agora: ${summary.balance} · meta de hoje: ${summary.todayGoal}.`
      : 'Retirada desfeita. Saldo recalculado.',
  };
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
    || (db.publicationBalanceAdjustments || []).some((x) => x.sellerId === seller.id)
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
    'publications', 'publicationPauses', 'publicationBalanceAdjustments',
    'rankNotifications', 'pontoReports']) {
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
// Logomarca oficial embutida em base64 (2026-12-28): a publicação achatada de
// teste só sobe arquivos de texto UTF-8, então o PNG transparente não
// pode depender de arquivo binário no repositório. A fonte continua sendo
// public/logo-ss-empreendimentos.png; se a logo mudar, regenere o bloco
// entre os marcadores a partir desse arquivo (ver README, "Publicar").
// BEGIN LOGO_SS_EMPREENDIMENTOS_PNG_BASE64
const LOGO_SS_EMPREENDIMENTOS_PNG_BASE64 = [
  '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'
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
// iguais): símbolo SS dourado da logomarca oficial (2026-12-28) sobre o azul-marinho
// da marca (#0a1428) com faixa dourada "CRM" + gráfico embaixo —
// o ponto usa faixa branca "PONTO" + relógio, p/ diferenciar de
// relance na tela inicial. Fontes em public/icon-192.png, icon-512.png,
// icon-maskable-512.png (respiro maior p/ máscara do Android) e
// apple-touch-icon.png (180, iPhone). Embutidos em base64 como a
// logo/banner: a publicação achatada só sobe texto UTF-8. Se a logo
// mudar, regenere os blocos a partir das fontes em public/.
// BEGIN ICON_192_PNG_BASE64
const ICON_192_PNG_BASE64 = [
  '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',
  'AABJRU5ErkJggg=='
].join('');
// END ICON_192_PNG_BASE64
// BEGIN ICON_512_PNG_BASE64
const ICON_512_PNG_BASE64 = [
  'iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAMAAADDpiTIAAADAFBMVEWjkmliZFvi0Z7k4sktKBvXrmWioI/RuIqbbRrUnS311mOTclZsUya0iCc7QUo9QTpB',
  'KBomNVlQP0C+wbLuwDx+gXEKFCjTrjcTHDX85Yd7VxUNGDH86pf99LcUGijYsjf89saCXBfHljaJYxr62nYaITr77KXJpjYBCialeSj98an9+deVbCTotUea',
  'cya3iTX71WnoulU4NUglJjrluDknKkPXp0b1xVn84XsXFxr9+eWVahtoRgiKZiP3ymRXNwd3VAtGKQSXeTS4hyqphDVEO0f324bGlC3HmURoSBVWSEq7lDdu',
  'YC+lfDRJQ0o5JAgkHBa5lEdzSwhWOhQ3KBY2NSonJyhGODnqxGZIMxU5Njfrwln57LUqIhephkW0i0XRnTXXq1XIpVhnVEvnyHe4llYdJUHBjjObcR1LMgnX',
  't2bjrDlXRTmjdRx4VyXas1jLokccISljPQYMEh1GOCWGaVTyvEasgSxnVlJyTBUtMUhKRSz+8JvBjSx5ZVSliVY6OlFXRyiXeFnHqGbs1Ic0LDdDLRThrUTx',
  'vVRIRThbQhd1ZUnp15hIRFHDnFT2wkiJdDVYVUh0WUnku2RmSSWEWgyHaTaniGPp58YFDRx3d2YnGguagjMxLkJnZle3l2d0XFHn2aU2Kyjny4Xxuj3XuXfY',
  '1bZmSTrp5blaV1NoWCyJdVd2ZjGnlGfGxaf27Md2YiuYiWZjTUeDXSOTazT025Q0HQRXS1KYekWZhFdSPTi4pXdVPCVoVjuJdUW4qYfcskpRLQJpYkeHhnbK',
  'tXbs03qqklbZxYfr4qn701x2VzdcUy14c1ebhEm5tpnj2raZlHfGuInzzHUsMTVdQghtURd8YRimmnbaw3apqJW7pWgjHSeppIfGqnWjfUOyjVO7oljLsmXJ',
  'w5iskTXb0pqKYg2HhGjWyZbRnURCPFJaUzqNciiYmYeskUaxfie6uaOEfGXEu5TTyqb++/FtUgmBaUiqonm5s4nZ06bly5aDXDbDmmjTrGTcwWthPhFnaWRN',
  'soWEAABzkUlEQVR42u29CUDTZ7rvj0ttZz/n3vsPJIRAFiKJITGiwUwSEkIakzIRAojsCIICrQLi1LF1qdW612pdqra1oz06Lq1tx+rY033vnOm+b9NpO11m',
  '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',
  'YII='
].join('');
// END ICON_512_PNG_BASE64
// BEGIN ICON_MASKABLE_512_PNG_BASE64
const ICON_MASKABLE_512_PNG_BASE64 = [
  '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',
  'wOCUH2qxAL5QmZgzEGj1o98AQnBDyY2SPhBXX4s4qQOMqWBxzoIfDzBtQ9bRAU8Ij+hFT0ker+O1Nvx48HSg+9XVt9Q5xAIBBWDsbQNk3cTYn+ciw/83KZ6P',
  'PE+YiSfF413+AFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCj',
  'AFCjAFCjAFCjAFCjAFCjAFCjAFCjAFAA6CugAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCjAFCj',
  'AFC7rAEQU5vWlpZNbVpbWha1aW1p6dSmtVEAKADUKADUKADUKADUKADUKADUKADUKADUKADUKADUKADUKADUKADUKADUKADUKADUKADUKADUKADUKADUKADU',
  'KADUKADUKACpsKy8EMui3pteAORl33xN0O7aszWLIjCNAMhKv0YsC7UKZx514PRRgOtk4VvbZbKtVAOmCwB518jEkacbiLMpAdMDgKxscbTjLWTX0CAwPQDI',
  'u0sW9YATKgHTBYBrKAAUgEQCwB6QQQGYbgCA01EPiTkhJx3/X9aIjES1sUAW918c7xeiAMTtfXB9+dabH7yuoqZbLBZ311SsXH3X9vLsrKhtxRGOVkofiZwR',
  'P0HWGP88BSBxAGRlZdsf/LlYgLtIbCsB/bTmupvLIxjI2hrzaLXumpqK6x6MTc4In6Am9gPn3SyI+OOCivQsCkBiAMjLcq7u5jwf3lISVAADIZ8ryy6Lfbyi',
  'jCFn9fbsmDIQ9RPIbo5duNZE/nkZBSBBAGRl2SsEI3gUXCq+zpkV4r84ztmEv7X6R7FyiGifQFYTy6PReaEAJASArCxnhUw2ujcfzBojAOhvCR6M/hDRP4HM',
  'HkMCsq6jACQLgKzsBwWyeHxZMQ4A4K91O7PiB2BlDL34UfQnogBMHIC8H9XI4vPk+AAAuKLNSsX6BFFpSc97UEYBSA4AeXaxTJBUAOA5yrPiBSAkzvBESkwV',
  'IDkA5G2PfySPG4Bojor1CaLBAjWgjAKQFADytstSAIBAtj0vXgCiVYJZ2TUUgKQAkBdDh+HT4UaLgN8ZmAgAkeVdTACiNIPyYjQdKAATBCCrXBy95L/Z/qPy',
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
  // Logomarca oficial do Flavio (2026-12-28): SS dourado 3D,
  // Capital prateado, Prime dourado, PNG transparente, integrada à tela.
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
    upcomingReminders, premiacaoPeriod, premiacaoRanking, trainingGoal,
    normalizeRoulette, roulettePublicSpin, ROULETTE_DURATION_MS,
    ROULETTE_DEFAULT_DURATION_MS, ROULETTE_MIN_DURATION_MS,
    ROULETTE_MAX_DURATION_MS, normalizeRouletteDurationMs,
    ROULETTE_PRESENCE_TTL_MS, rouletteManagerActiveUntil,
    touchRoulettePresence, clearRoulettePresence,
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
