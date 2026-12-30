"use strict";
/* ============================================================
   CRM SS Capital Prime — Fase 1 (frontend standalone)
   HTML/CSS/JS puros, sem dependências. Um único estado vindo
   de GET /api/state; após cada mutação, recarrega o state.
   Contrato: CONTRACT.md (backend ↔ frontend).
   ============================================================ */

/* ---------- Constantes do contrato ---------- */
const SEGMENTS = { veiculos: "Veículos", imoveis: "Imóveis", pesados: "Veículos pesados", rural: "Crédito rural", outros: "Outros" };
const STAGES = { novo: "Novo", contato: "Em contato", qualificacao: "Qualificação", proposta: "Proposta", negociacao: "Negociação", fechado_ganho: "Fechado (ganho)", fechado_perdido: "Fechado (perdido)" };
const SOURCES = { tiktok: "TikTok", facebook: "Facebook", instagram: "Instagram", trafego_pago: "Tráfego pago", captacao_propria: "Captação própria", plantao_vendas: "Plantão de vendas", whatsapp: "WhatsApp", indicacao: "Indicação", site: "Site", evento: "Evento" };
const MARITAL = { solteiro: "Solteiro(a)", casado: "Casado(a)", uniao_estavel: "União estável", divorciado: "Divorciado(a)", viuvo: "Viúvo(a)" };
const ROLES = { gestor: "Gestor", administrativo: "Administrativo", vendedor: "Vendedor" };
/* Nome completo vigente da empresa (decisão do Flavio em 2026-12-14).
   O servidor manda o nome gravado (bootstrap/state); este é o padrão. */
const COMPANY_NAME_DEFAULT = "SS Capital Prime Empreendimentos";
const companyName = () => {
  const fromState = S.data && S.data.settings && S.data.settings.companyName;
  return (typeof fromState === "string" && fromState.trim()) || S.companyName || COMPANY_NAME_DEFAULT;
};
const ACTIVITY_TYPES = { ligacao: "Ligação", whatsapp: "WhatsApp", reuniao: "Reunião", visita: "Visita" };
const SALE_STATUS = { aguardando: ["Aguardando o administrativo", "badge-warn"], aprovada: ["Aprovada", "badge-ok"], devolvida: ["Devolvida", "badge-bad"] };
/* Código da tabela/comissão: COD 1 a 7, cada um uma comissão diferente.
   Vai no fechamento e em destaque na ficha, p/ o administrativo preencher
   na administradora sem errar. Vazio = venda antiga sem código (não trava). */
const SALE_CODES = { 1: "Código 1", 2: "Código 2", 3: "Código 3", 4: "Código 4", 5: "Código 5", 6: "Código 6", 7: "Código 7" };
const saleCodeLabel = (code) => (SALE_CODES[code] || "");
/* Assembleia: venda aprovada lança automática no borderô da semana
   como aguardando assembleia; pronta p/ enviar só após a data da
   assembleia ser confirmada pelo administrativo/gestor. */
const assemblyOfSale = (sale) => (sale && sale.assembly && typeof sale.assembly === "object"
  ? sale.assembly : { date: "", confirmedAt: null });
const assemblyConfirmedSale = (sale) => {
  const a = assemblyOfSale(sale);
  return !!(a.date && a.confirmedAt);
};
const assemblyBadgeHtml = (sale) => {
  if (!sale || sale.isTest || sale.status !== "aprovada") return "";
  const a = assemblyOfSale(sale);
  return assemblyConfirmedSale(sale)
    ? `<span class="badge badge-ok">✓ Assembleia ${fmtDate(a.date)} · borderô pronto</span>`
    : `<span class="badge badge-warn">⏳ Aguardando assembleia${a.date ? " · " + fmtDate(a.date) : ""} · borderô previsto</span>`;
};
/* Carta total/contratada = sale.value. Carta líquida = o que o cliente
   pega: contratada − lance embutido (automática, editável manualmente).
   Venda antiga sem líquida salva calcula pela fórmula, sem travar. */
const autoNetCredit = (value, bidPercent) => {
  const v = Number(value) || 0;
  if (!(v > 0)) return null;
  const bid = Math.round(v * (Number(bidPercent) || 0)) / 100;
  return Math.max(0, Math.round((v - bid) * 100) / 100);
};
const saleNetCredit = (sale) => {
  if (!sale) return null;
  if (sale.netCredit != null) return Number(sale.netCredit);
  if (!(Number(sale.value) > 0)) return null;
  return Math.max(0, Math.round((Number(sale.value) - (Number(sale.bidValue) || 0)) * 100) / 100);
};
const saleCodeOptions = (selected) => `<option value="">Selecione o código</option>`
  + Object.entries(SALE_CODES).map(([v, label]) =>
    `<option value="${v}" ${String(selected || "") === v ? "selected" : ""}>${label}</option>`).join("");
/* Indicação (pedido do Flavio, 2026-12-18): origem + quem indicou
   acompanham o cliente e a venda fechada, com selo visível. */
const referralOfLead = (lead) => ({
  source: (lead && SOURCES[lead.source]) ? lead.source : "captacao_propria",
  referredByName: lead && lead.source === "indicacao" ? String(lead.referredByName || "") : "",
  referredByLeadId: lead && lead.source === "indicacao" ? (lead.referredByLeadId || null) : null
});
const referralOfSale = (sale, lead) => {
  if (sale && SOURCES[sale.source]) return {
    source: sale.source,
    referredByName: sale.source === "indicacao" ? String(sale.referredByName || "") : "",
    referredByLeadId: sale.source === "indicacao" ? (sale.referredByLeadId || null) : null
  };
  return referralOfLead(lead);
};
const referralBadgeHtml = (ref) => ref && ref.source === "indicacao"
  ? `<span class="badge badge-gold">🤝 Indicação${ref.referredByName ? " de " + esc(ref.referredByName) : ""}</span>` : "";
const referrerOptions = (selected, excludeLeadId) => `<option value="">Quem indicou não está cadastrado</option>`
  + (D().leads || []).filter((l) => l.id !== excludeLeadId)
    .map((l) => `<option value="${esc(l.id)}" ${l.id === selected ? "selected" : ""}>${esc(l.name)}</option>`).join("");
const TABS = [
  ["painel", "Painel"], ["gamificacao", "Gamificação"], ["premiacao", "Premiação"], ["graficos", "Gráficos"], ["leads", "Leads"],
  ["retornos", "Retornos"], ["levantamento", "Levantamento"], ["vendas", "Vendas"],
  ["publicacoes", "Publicações"],
  ["administrativo", "Administrativo"], ["comissoes", "Comissões"], ["bordero", "Borderô"],
  ["equipe", "Equipe"], ["treinamentos", "Treinamentos"]
];
const TAB_SUB = {
  painel: "O resultado do mês em um só lugar: meta, Corrida da Meta, indicadores de produção, funil e retornos.",
  gamificacao: "Ranking de vendedores e equipes pelo valor aprovado, mais agendamentos, visitas e conversão.",
  premiacao: "Roleta de premiação ao vivo na TV e destaques do mês, do trimestre e do ano — só os gestores veem. Só venda aprovada conta; o prêmio quem define é a gestão.",
  graficos: "Indicadores de produção, leads por semana, produção por mês e resultado por vendedor, equipe e segmento.",
  leads: "Todos os clientes e interessados, da captação ao fechamento — com o histórico de atividades de cada um.",
  retornos: "Central de lembretes de retorno: quem precisa de contato e quando.",
  levantamento: "Levantamento de necessidade: o que o cliente quer, quanto pode e quem decide.",
  vendas: "Fechamento ganho e vendas registradas, aguardando conferência do administrativo ou já aprovadas.",
  publicacoes: "Meta diária de publicações por vendedor (padrão 50, editável pelo gestor): lançou no fim do dia, o que faltar acumula para o próximo dia útil.",
  administrativo: "Conferência da documentação, pré-checagem, pagamento e comprovante antes da Gamificação.",
  comissoes: "Comissão de cada venda aprovada, pela grade única da administradora e código — vale para todos os segmentos — com parcelas de recebimento previstas, recebidas e pagas.",
  bordero: "Borderô para a empresa pagar o representante e folha de pagamento dos vendedores. Só o gestor vê esta aba.",
  equipe: "Vendedores, equipes, metas, acessos ao CRM e administradoras de consórcio.",
  treinamentos: "Bônus de quem bate a meta do ciclo: Treinamento de Vendas, Oratória e Organização Financeira, etapa por etapa, com certificado."
};

let shellSignature = null; /* estrutura (banner/menu/sessão) já montada */
/* Listas grandes renderizam 60 cartões por vez ("Mostrar mais"):
   gerar/parsear milhares de cartões de uma vez travava a troca de
   aba. Filtro/busca continuam valendo sobre a base inteira. */
const LIST_PAGE = 60;
const listLimits = {};
function pagedSlice(key, signature, items) {
  const cur = listLimits[key];
  const limit = cur && cur.signature === signature ? cur.limit : LIST_PAGE;
  listLimits[key] = { signature, limit };
  return items.slice(0, limit);
}
/* Redesenha devolvendo o foco ao controle equivalente (M10):
 * filtro e "Mostrar mais" não jogam o foco de teclado no corpo. */
function renderKeepingFocus(selector) {
  renderApp();
  const again = selector ? $(selector) : null;
  if (again && typeof again.focus === "function") again.focus({ preventScroll: true });
}
function showMoreHtml(key, total) {
  const cur = listLimits[key];
  if (!cur || total <= cur.limit) return "";
  return `<div style="text-align:center;margin:16px 0"><button class="btn btn-ghost" data-action="show-more" data-list="${esc(key)}">Mostrar mais (${fmtNum(cur.limit)} de ${fmtNum(total)})</button></div>`;
}

/* ---------- Estado global ---------- */
/* "Hoje" sempre no fuso de Brasília (America/Sao_Paulo), nunca em UTC. */
const TODAY_SP_FMT = new Intl.DateTimeFormat("en-CA", { timeZone: "America/Sao_Paulo", year: "numeric", month: "2-digit", day: "2-digit" });
let todaySpCache = { at: 0, value: "" };
function todaySP() {
  /* Chamado em loops de lista: formatador e valor em cache (30 s). */
  const now = Date.now();
  if (now - todaySpCache.at < 30000 && todaySpCache.value) return todaySpCache.value;
  todaySpCache = { at: now, value: TODAY_SP_FMT.format(new Date(now)) };
  return todaySpCache.value;
}
const S = {
  user: null, data: null, tab: "painel", companyName: null,
  month: todaySP().slice(0, 7),
  leadSearch: "", leadStage: "", leadSegment: "", leadSeller: "", leadSource: "", saleSource: "",
  comSeller: "", comTeam: "", comAdm: "", comCode: "", comStatus: "", comPeriod: "semana", comWeek: todaySP(),
  borSeller: "", borTeam: "", borAdm: "", borCode: "", borStatus: "", borPeriod: "semana", borWeek: todaySP(),
  paySeller: "", payPeriod: "semana", payWeek: todaySP(), borderoData: null, folhaData: null, borderoKey: "", folhaKey: "",
  payrollMonth: shiftMonth(todaySP().slice(0, 7), -1), payrollData: null, payrollKey: "",
  /* Simulação de comissão/premiação (só gestor): vive só na memória
     da tela — nada é gravado, nenhuma venda/comissão nasce dela. */
  simSeller: "", simAdm: "", simSegment: "imoveis", simCode: "4",
  simCard: 350000, simSoldMonth: 350000, simSoldLinear: 0, simDate: todaySP(),
  pubPeriod: "dia", pubDetailSeller: "", pubFormSeller: "", pubFormDate: todaySP(),
  /* Premiação/Destaques (só gestor): busca sob demanda ao abrir a
     aba, nunca no carregamento geral — CRM leve. */
  premPeriodo: "mes", premRef: todaySP().slice(0, 7),
  premData: null, premKey: "", premError: "", trainData: null, trainError: "",
  pubPauseSeller: "", pubPauseDate: todaySP(), pubZeroSeller: "",
  loading: false
};
const $ = (sel, root) => (root || document).querySelector(sel);
const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));
const esc = (v) => String(v == null ? "" : v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
/* URL segura p/ src/href (B7): só caminho relativo da própria origem,
 * https ou foto em data URL (jpeg/png/webp). javascript:, data:text,
 * http e //outro-site caem no reserva — escape sozinho não basta
 * quando a URL um dia vier de cadastro editável. */
function safeUrl(v, fallback) {
  const raw = String(v == null ? "" : v).trim();
  if (!raw || /[\u0000-\u0020\\]/.test(raw)) return fallback || "";
  if (/^data:image\/(?:png|jpe?g|webp);base64,/i.test(raw)) return raw;
  if (/^https:\/\//i.test(raw)) return raw;
  if (/^[a-z][a-z0-9+.-]*:/i.test(raw) || raw.startsWith("//")) return fallback || "";
  return raw;
}

/* ---------- Formatação pt-BR ---------- */
const BRL = new Intl.NumberFormat("pt-BR", { style: "currency", currency: "BRL" });
const fmtMoney = (v) => BRL.format(Number(v) || 0);
/* Valor sempre inteiro, sem corte: a fonte encolhe conforme o tamanho do
   valor e a largura real do contêiner (unidade cqi). O pai precisa ser
   container-type:inline-size (.cine-numbers, .cine-card, .podium-card).
   maxPx é o teto (valor curto continua gigante); insetPx desconta
   padding/borda da caixa do valor; os fatores estimam a largura do texto
   em em com folga (Arial Black é mais larga que Arial bold). */
function fitMoneyStyle(v, maxPx, insetPx, black) {
  const text = fmtMoney(v);
  let em = 0;
  for (const ch of text) {
    if (ch >= "0" && ch <= "9") em += black ? 0.82 : 0.60;
    else if (ch === "." || ch === ",") em += black ? 0.42 : 0.32;
    else if (ch === " " || ch === "\u00a0") em += black ? 0.42 : 0.32;
    else em += black ? 0.88 : 0.76; /* R, $ e sinal */
  }
  return `style="font-size:min(${maxPx}px,calc((100cqi - ${insetPx}px) / ${em.toFixed(2)}))"`;
}
const NUM_FMT = new Intl.NumberFormat("pt-BR");
const fmtNum = (v) => NUM_FMT.format(Number(v) || 0);
const DATE_SP_FMT = new Intl.DateTimeFormat("pt-BR", { timeZone: "America/Sao_Paulo" });
const TIME_SP_FMT = new Intl.DateTimeFormat("pt-BR", { timeZone: "America/Sao_Paulo", hour: "2-digit", minute: "2-digit" });
const MONTH_FMT = new Intl.DateTimeFormat("pt-BR", { month: "long", year: "numeric" });
const monthLabelCache = new Map();
function fmtDate(iso) {
  if (!iso) return "—";
  const raw = String(iso);
  /* Data pura (AAAA-MM-DD) é o dia civil em America/Sao_Paulo:
     monta dd/mm/aaaa direto, sem o fuso do aparelho deslocar o dia.
     Data-hora converte para São Paulo, igual ao fmtDateTime. */
  const pure = /^(\d{4})-(\d{2})-(\d{2})$/.exec(raw);
  if (pure) {
    const check = new Date(Date.UTC(+pure[1], +pure[2] - 1, +pure[3]));
    if (check.getUTCFullYear() !== +pure[1]
      || check.getUTCMonth() !== +pure[2] - 1
      || check.getUTCDate() !== +pure[3]) return "—";
    return pure[3] + "/" + pure[2] + "/" + pure[1];
  }
  const d = new Date(raw);
  return isNaN(d) ? "—" : DATE_SP_FMT.format(d);
}
function fmtDateTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return isNaN(d) ? "—" : DATE_SP_FMT.format(d) + " às " + TIME_SP_FMT.format(d);
}
function monthLabel(ym) {
  if (monthLabelCache.has(ym)) return monthLabelCache.get(ym);
  const [y, m] = ym.split("-").map(Number);
  const label = MONTH_FMT.format(new Date(y, m - 1, 1));
  const out = label.charAt(0).toUpperCase() + label.slice(1); /* "Dezembro de 2026", só a 1ª letra */
  monthLabelCache.set(ym, out);
  return out;
}
/* Plural de verdade: plural(1, "venda", "vendas") → "1 venda". */
const plural = (n, one, many) => fmtNum(n) + " " + (Number(n) === 1 ? one : many);
/* Valor abreviado p/ espaços estreitos: R$ 1,5 mi · R$ 850 mil */
function fmtMoneyShort(v) {
  const n = Number(v) || 0, abs = Math.abs(n);
  const trim = (x) => x.toLocaleString("pt-BR", { maximumFractionDigits: 1 });
  /* Arredondou para 1.000 mil (ex.: 999.999): promove p/ mi. */
  const milRounded = Math.round((n / 1e3) * 10) / 10;
  if (abs >= 1e6 || Math.abs(milRounded) >= 1000) return "R$ " + trim(n / 1e6) + " mi";
  if (abs >= 1e5) return "R$ " + trim(n / 1e3) + " mil";
  return fmtMoney(n);
}
/* Busca sem acento e sem caixa: "joao" encontra "João". */
const normalizeText = (v) => String(v || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
function shiftMonth(ym, delta) {
  const [y, m] = ym.split("-").map(Number);
  const d = new Date(y, m - 1 + delta, 1);
  return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0");
}
function addDaysStr(dateStr, days) {
  const d = new Date(dateStr + "T12:00:00Z");
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}
function weekStartMonday(dateStr) {
  const d = new Date(dateStr + "T12:00:00Z");
  const dow = d.getUTCDay();
  return addDaysStr(dateStr, dow === 0 ? -6 : 1 - dow);
}
const weekLabelCache = new Map();
const weekLabel = (dateStr) => {
  const key = dateStr || todaySP();
  if (weekLabelCache.has(key)) return weekLabelCache.get(key);
  const start = weekStartMonday(key);
  const out = "Semana de " + fmtDate(start) + " a " + fmtDate(addDaysStr(start, 6));
  if (weekLabelCache.size > 256) weekLabelCache.clear();
  weekLabelCache.set(key, out);
  return out;
};
const weekBoundsCache = new Map();
function dateInPeriod(dateStr, period, week) {
  if (period === "todos") return true;
  if (!dateStr) return false;
  if (period === "semana") {
    /* Limites calculados uma vez por semana, não por parcela/comissão. */
    const key = week || todaySP();
    let bounds = weekBoundsCache.get(key);
    if (!bounds) {
      const start = weekStartMonday(key);
      bounds = [start, addDaysStr(start, 6)];
      if (weekBoundsCache.size > 64) weekBoundsCache.clear();
      weekBoundsCache.set(key, bounds);
    }
    return dateStr >= bounds[0] && dateStr <= bounds[1];
  }
  return String(dateStr).slice(0, 7) === S.month;
}
const periodScopeLabel = (period, week) => period === "todos" ? "todos os períodos"
  : period === "semana" ? weekLabel(week) : monthLabel(S.month);
const dueDateLabel = (inst, periodicity) => periodicity === "semanal" && inst.dueDate
  ? weekLabel(inst.dueDate)
  : monthLabel(inst.dueMonth || String(inst.dueDate || "").slice(0, 7));
/* Iniciais sem quebrar com emoji: pega a 1ª letra/número de cada
   parte (emoji/símbolo é pulado; nome só de emoji vira "?"). */
const initials = (name) => String(name || "?").trim().split(/\s+/)
  .map((part) => { const m = /[\p{L}\p{N}]/u.exec(part); return m ? m[0].toUpperCase() : ""; })
  .filter(Boolean).slice(0, 2).join("") || "?";
const onlyDigits = (v) => String(v || "").replace(/\D/g, "");

/* Máscara de dinheiro brasileira ao digitar: 30000000 → 300.000,00 (dígitos são centavos). */
function maskMoneyValue(digits, signed) {
  const negative = !!signed && /^\s*-/.test(String(digits == null ? "" : digits));
  const d = onlyDigits(digits).replace(/^0+(?=\d)/, "").slice(0, 15);
  if (!d) return negative ? "-" : "";
  const cents = d.padStart(3, "0");
  const int = cents.slice(0, -2).replace(/\B(?=(\d{3})+(?!\d))/g, ".");
  return (negative ? "-" : "") + int + "," + cents.slice(-2);
}
function parseMoney(str) {
  const d = onlyDigits(str);
  if (!d) return 0;
  /* Sinal preservado: ajuste de comissão pode ser negativo. */
  const value = parseInt(d, 10) / 100;
  return /^\s*-/.test(String(str)) ? -value : value;
}
/* Renda 4x (regra do Flavio, 2026-12-22): no fechamento ganho o
   vendedor coloca a renda do cliente, a renda tem que ser 4x o valor
   da parcela (a MAIOR entre original e reduzida) e a ficha vai
   completa (RG, CPF e todos os dados). A conta ao vivo aparece no
   fechamento e na ficha; quem trava de verdade é o servidor. */
const INCOME_RULE_REMINDER = "Renda tem que ser 4x o valor da parcela — complete a ficha do cliente (RG, CPF e todos os dados).";
function incomeRuleCalc(monthlyIncome, installmentOriginal, installmentReduced) {
  const income = Number(monthlyIncome) > 0 ? Number(monthlyIncome) : null;
  const installment = Math.max(Number(installmentOriginal) || 0,
    Number(installmentReduced) || 0);
  const minimumIncome = installment > 0 ? Math.round(installment * 4 * 100) / 100 : null;
  return {
    monthlyIncome: income,
    installment: installment > 0 ? installment : null,
    minimumIncome,
    ok: !!income && minimumIncome !== null && income >= minimumIncome
  };
}
function incomeRuleBoxHtml(id) {
  return `<div class="income-rule-box">
    <p class="form-note" style="margin:0 0 10px"><strong>${INCOME_RULE_REMINDER}</strong></p>
    <div id="${id}" class="income-rule" role="status"></div>
  </div>`;
}
function paintIncomeRule(el, calc, exception) {
  if (!el) return;
  const conta = calc.installment
    ? `Parcela (maior): <strong>${fmtMoney(calc.installment)}</strong>`
      + ` · Renda mínima (4x a parcela): <strong>${fmtMoney(calc.minimumIncome)}</strong>`
      + ` · Renda informada: <strong>${calc.monthlyIncome ? fmtMoney(calc.monthlyIncome) : "não informada"}</strong>`
    : "Informe a parcela original e a reduzida para conferir a renda mínima (4x a maior parcela).";
  let selo;
  if (!calc.monthlyIncome) {
    selo = `<span class="badge badge-bad">Sem renda informada — a venda não finaliza sem a renda do cliente</span>`;
  } else if (!calc.installment) {
    selo = `<span class="badge badge-warn">Falta a parcela para conferir os 4x</span>`;
  } else if (calc.ok) {
    selo = `<span class="badge badge-ok">✓ Renda atinge 4x a parcela</span>`;
  } else if (exception && Number(exception.monthlyIncome) === calc.monthlyIncome
    && Number(exception.installment) === calc.installment) {
    selo = `<span class="badge badge-warn">Renda abaixo de 4x a parcela — exceção do gestor registrada`
      + `${exception.byName ? " por " + esc(exception.byName) : ""}`
      + `${exception.at ? " em " + esc(fmtDateTime(exception.at)) : ""}</span>`;
  } else {
    selo = `<span class="badge badge-bad">Renda abaixo de 4x a parcela — falta ${fmtMoney(calc.minimumIncome - calc.monthlyIncome)} de renda para finalizar</span>`;
  }
  el.innerHTML = `<span class="income-rule-conta">${conta}</span> ${selo}`;
}
function moneyInputValue(v) {
  /* Zero de verdade (ex.: entrada zerada) mostra 0,00; campo vazio
     (null/undefined/"") continua em branco — não vira zero nem null.
     Negativo (ajuste/diferença) mostra o sinal, nunca vira positivo. */
  if (v === null || v === undefined || v === "") return "";
  const n = Number(v);
  return Number.isFinite(n)
    ? (n < 0 ? "-" : "") + maskMoneyValue(String(Math.round(Math.abs(n) * 100))) : "";
}
function maskCpf(v) {
  const d = onlyDigits(v).slice(0, 11);
  return d.replace(/(\d{3})(\d)/, "$1.$2").replace(/(\d{3})(\d)/, "$1.$2").replace(/(\d{3})(\d{1,2})$/, "$1-$2");
}
function maskPhone(v) {
  const d = onlyDigits(v).slice(0, 11);
  if (d.length <= 2) return d ? "(" + d : "";
  if (d.length <= 6) return "(" + d.slice(0, 2) + ") " + d.slice(2);
  if (d.length <= 10) return "(" + d.slice(0, 2) + ") " + d.slice(2, 6) + "-" + d.slice(6);
  return "(" + d.slice(0, 2) + ") " + d.slice(2, 7) + "-" + d.slice(7);
}
function waLink(phone, text) {
  let d = onlyDigits(phone);
  if (d && d.length <= 11) d = "55" + d;
  return "https://wa.me/" + d + (text ? "?text=" + encodeURIComponent(text) : "");
}

/* ---------- Ícones SVG inline ---------- */
const ICON_PATHS = {
  painel: "M4 20V10M10 20V4M16 20v-8M22 20H2",
  gamificacao: "M8 21h8M12 17v4M7 4h10v5a5 5 0 0 1-10 0V4zM7 6H4a1 1 0 0 0-1 1c0 2.2 1.8 4 4 4M17 6h3a1 1 0 0 1 1 1c0 2.2-1.8 4-4 4",
  premiacao: "M12 15a6 6 0 1 0 0-12 6 6 0 0 0 0 12zM8.5 14 7 22l5-3 5 3-1.5-8M12 6l1.2 2.4L16 9l-2 2 .5 2.8L12 12.5 9.5 13.8 10 11 8 9l2.8-.6L12 6z",
  graficos: "M4 20V6M4 20h16M8 16v-5M12 16V8M16 16v-8",
  leads: "M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM22 21v-2a4 4 0 0 0-3-3.9M16 3.1a4 4 0 0 1 0 7.8",
  retornos: "M3 12a9 9 0 1 0 3-6.7L3 8M3 3v5h5M12 7v5l3 2",
  levantamento: "M9 5H7a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-2M9 3h6v4H9zM9 12h6M9 16h4",
  vendas: "M12 2v20M17 6.5c-.8-1.4-2.6-2-5-2-3 0-5 1.3-5 3.2 0 4.6 10 2.6 10 7 0 2-2.2 3.3-5 3.3-2.6 0-4.4-.9-5.2-2.4",
  administrativo: "M12 3l7 3v5c0 4.6-3 8.4-7 10-4-1.6-7-5.4-7-10V6l7-3zM9 12l2 2 4-4",
  publicacoes: "M3 11v3l4 1 11 5V5L7 10H3zM7 15v4a2 2 0 0 0 4 0v-3M18 9a4 4 0 0 1 0 6",
  comissoes: "M19 5L5 19M7 10a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5zM17 20a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z",
  bordero: "M6 2h9l5 5v15H6zM14 2v6h6M9 13h6M9 17h6",
  atividades: "M8 2v4M16 2v4M3 9h18M5 4h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zM9 16l2 2 4-4",
  equipe: "M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM23 21v-2a4 4 0 0 0-3-3.9M16 3.1a4 4 0 0 1 0 7.8",
  treinamentos: "M12 3L2 8l10 5 10-5zM6 10.5V16c0 1.5 2.7 3 6 3s6-1.5 6-3v-5.5M22 8v6",
  busca: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM21 21l-4.3-4.3",
  alerta: "M12 3L2 20h20L12 3zM12 10v4M12 17.5v.5",
  meta: "M12 12h.01M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10z",
  cota: "M4 8a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v2a2 2 0 0 0 0 4v2a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-2a2 2 0 0 0 0-4V8zM13 6v2M13 11v2M13 16v2",
  relogio: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 7v5l3 2",
  telefone: "M5 4h4l2 5-2.5 1.5a12 12 0 0 0 5 5L15 13l5 2v4a2 2 0 0 1-2 2A17 17 0 0 1 3 6a2 2 0 0 1 2-2z",
  check: "M4 12.5l5 5L20 6.5",
  whatsapp: "M21 11.5a8.5 8.5 0 0 1-12.4 7.5L3 21l2-5.4A8.5 8.5 0 1 1 21 11.5zM8.5 7.5c.3 3.4 4.6 7.7 8 8l1.5-2-3-1.5-1.5 1a9.6 9.6 0 0 1-3-3l1-1.5L10 5.5z",
  reuniao: "M17 21v-2a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4v2M10 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM23 21v-2a4 4 0 0 0-3-3.9M16 3.1a4 4 0 0 1 0 7.8",
  visita: "M12 21s7-5.6 7-11a7 7 0 1 0-14 0c0 5.4 7 11 7 11zM12 13a3 3 0 1 0 0-6 3 3 0 0 0 0 6z",
  x: "M6 6l12 12M18 6L6 18"
};
const icon = (name, cls) =>
  `<svg class="${cls || ""}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${ICON_PATHS[name] || ICON_PATHS.painel}"/></svg>`;
/* Metais da premiação: gradientes reutilizados por troféu, louros e coroa */
const METALS = {
  gold:   { hi: "#fff6d5", light: "#ffe27a", mid: "#d4af37", deep: "#a87f1d", dark: "#6e520e", ink: "#4d3903" },
  silver: { hi: "#ffffff", light: "#eef2f8", mid: "#c7cedb", deep: "#8f9bb3", dark: "#5b6b82", ink: "#3d4657" },
  bronze: { hi: "#ffe8d2", light: "#f0c49a", mid: "#cd8a52", deep: "#9c5f2c", dark: "#6b3f18", ink: "#4d2c0d" }
};
const metalOf = (m) => METALS[m] || METALS.gold;
function metalDefs(id, c) {
  return `<defs>
    <linearGradient id="${id}-body" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="${c.deep}"/><stop offset=".22" stop-color="${c.light}"/>
      <stop offset=".45" stop-color="${c.hi}"/><stop offset=".62" stop-color="${c.mid}"/>
      <stop offset=".85" stop-color="${c.deep}"/><stop offset="1" stop-color="${c.dark}"/>
    </linearGradient>
    <linearGradient id="${id}-vert" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="${c.hi}"/><stop offset=".45" stop-color="${c.mid}"/>
      <stop offset="1" stop-color="${c.deep}"/>
    </linearGradient>
    <radialGradient id="${id}-glow" cx=".5" cy=".5" r=".5">
      <stop offset="0" stop-color="${c.light}" stop-opacity=".55"/>
      <stop offset=".6" stop-color="${c.mid}" stop-opacity=".18"/>
      <stop offset="1" stop-color="${c.mid}" stop-opacity="0"/>
    </radialGradient>
  </defs>`;
}
/* Troféu grande metálico (peça central do cartão), desenhado em SVG */
function trophySvg(metal) {
  const c = metalOf(metal), id = "trophy-" + (METALS[metal] ? metal : "gold");
  const spark = (x, y, s, d) =>
    `<path class="spark" style="animation-delay:${d}s" transform="translate(${x} ${y}) scale(${s})" d="M0-7 L1.8-1.8 L7 0 L1.8 1.8 L0 7 L-1.8 1.8 L-7 0 L-1.8-1.8 Z" fill="${c.hi}"/>`;
  return `<svg class="trophy" viewBox="0 0 120 122" aria-hidden="true">${metalDefs(id, c)}
    <ellipse cx="60" cy="58" rx="56" ry="54" fill="url(#${id}-glow)"/>
    <path d="M36 30 C16 26 10 44 19 56 C25 64 34 66 42 64" fill="none" stroke="url(#${id}-vert)" stroke-width="7" stroke-linecap="round"/>
    <path d="M84 30 C104 26 110 44 101 56 C95 64 86 66 78 64" fill="none" stroke="url(#${id}-vert)" stroke-width="7" stroke-linecap="round"/>
    <path d="M34 20 h52 v20 c0 19 -11.5 32 -26 32 s-26 -13 -26 -32 z" fill="url(#${id}-body)" stroke="${c.dark}" stroke-width="1.4"/>
    <path d="M34 20 h52 v7 c-8 4 -17 6 -26 6 s-18 -2 -26 -6 z" fill="${c.dark}" opacity=".28"/>
    <path d="M43 27 c-1 14 2 26 9 34 c-8 -3 -13 -12 -13 -24 z" fill="#ffffff" opacity=".38"/>
    <path d="M78 27 c1 12 -1 22 -6 29 c6 -4 9 -12 9 -21 z" fill="${c.dark}" opacity=".22"/>
    <rect x="30" y="13" width="60" height="11" rx="5.5" fill="url(#${id}-body)" stroke="${c.dark}" stroke-width="1.4"/>
    <rect x="34" y="15.5" width="52" height="3" rx="1.5" fill="#ffffff" opacity=".55"/>
    <path d="M60 36 l3.4 7.2 7.9 1 -5.8 5.5 1.5 7.8 -7 -3.8 -7 3.8 1.5 -7.8 -5.8 -5.5 7.9 -1 z"
      fill="${c.hi}" stroke="${c.deep}" stroke-width="1.2" stroke-linejoin="round"/>
    <path d="M54 72 h12 l3 14 h-18 z" fill="url(#${id}-body)" stroke="${c.dark}" stroke-width="1.2"/>
    <rect x="42" y="86" width="36" height="7" rx="3" fill="url(#${id}-vert)" stroke="${c.dark}" stroke-width="1.2"/>
    <rect x="34" y="93" width="52" height="16" rx="4" fill="#0a1830" stroke="url(#${id}-body)" stroke-width="2"/>
    <rect x="45" y="98.5" width="30" height="5" rx="2.5" fill="url(#${id}-body)"/>
    ${spark(20, 16, 1, 0)}${spark(102, 22, .8, .7)}${spark(94, 84, .65, 1.3)}${spark(24, 80, .55, 1.9)}
  </svg>`;
}
/* Coroa detalhada do campeão (e do título do cartaz) */
function crownSvg(cls) {
  const c = METALS.gold, id = "crown-gold" + (cls ? "-" + cls : "");
  return `<svg class="crown ${cls || ""}" viewBox="0 0 120 84" aria-hidden="true">${metalDefs(id, c)}
    <path d="M14 66 L8 24 L34 44 L46 16 L60 40 L74 16 L86 44 L112 24 L106 66 Z"
      fill="url(#${id}-body)" stroke="${c.dark}" stroke-width="1.8" stroke-linejoin="round"/>
    <path d="M14 66 L8 24 L34 44 L30 66 Z" fill="${c.dark}" opacity=".24"/>
    <path d="M106 66 L112 24 L86 44 L90 66 Z" fill="${c.dark}" opacity=".24"/>
    <path d="M46 16 L60 40 L58 66 L44 66 Z" fill="#ffffff" opacity=".22"/>
    <path d="M74 16 L86 44 L82 66 L70 66 Z" fill="#ffffff" opacity=".13"/>
    <path d="M22 56 Q60 44 98 56 L97 66 L23 66 Z" fill="#5d0f1c" opacity=".92"/>
    <path d="M26 57 Q60 47 94 57" fill="none" stroke="#a51f33" stroke-width="3" opacity=".8"/>
    <circle cx="8" cy="20" r="6" fill="url(#${id}-vert)" stroke="${c.dark}" stroke-width="1.3"/>
    <circle cx="46" cy="12" r="6.5" fill="url(#${id}-vert)" stroke="${c.dark}" stroke-width="1.3"/>
    <circle cx="60" cy="34" r="5" fill="url(#${id}-vert)" stroke="${c.dark}" stroke-width="1.2"/>
    <circle cx="74" cy="12" r="6.5" fill="url(#${id}-vert)" stroke="${c.dark}" stroke-width="1.3"/>
    <circle cx="112" cy="20" r="6" fill="url(#${id}-vert)" stroke="${c.dark}" stroke-width="1.3"/>
    <circle cx="6" cy="18" r="1.8" fill="#ffffff" opacity=".9"/>
    <circle cx="44" cy="10" r="2" fill="#ffffff" opacity=".95"/>
    <circle cx="72" cy="10" r="2" fill="#ffffff" opacity=".95"/>
    <circle cx="110" cy="18" r="1.8" fill="#ffffff" opacity=".9"/>
    <path d="M60 46 l6 7 -6 7 -6 -7 z" fill="#1746a6" stroke="#0a245c" stroke-width="1.3"/>
    <circle cx="34" cy="58" r="4" fill="#d43a3a" stroke="#7a1420" stroke-width="1.2"/>
    <circle cx="86" cy="58" r="4" fill="#1fa36b" stroke="#0b5c3a" stroke-width="1.2"/>
    <circle cx="47" cy="61" r="2.6" fill="#fff6d5" stroke="${c.dark}" stroke-width=".9"/>
    <circle cx="73" cy="61" r="2.6" fill="#fff6d5" stroke="${c.dark}" stroke-width=".9"/>
    <rect x="10" y="66" width="100" height="13" rx="5" fill="url(#${id}-body)" stroke="${c.dark}" stroke-width="1.6"/>
    <rect x="15" y="68.6" width="90" height="3.2" rx="1.6" fill="#ffffff" opacity=".55"/>
    <circle cx="28" cy="72.5" r="2.4" fill="${c.dark}"/><circle cx="60" cy="72.5" r="2.8" fill="#1746a6" stroke="${c.dark}"/>
    <circle cx="92" cy="72.5" r="2.4" fill="${c.dark}"/>
  </svg>`;
}
/* Louros desenhados: folhas pontudas com veio, ramos, bagas e laço */
function laurelSvg(metal) {
  const c = metalOf(metal), id = "laurel-" + (METALS[metal] ? metal : "gold");
  const cx = 60, cy = 58, r = 45;
  const leaf = (x, y, rot, s) =>
    `<g transform="translate(${x.toFixed(1)} ${y.toFixed(1)}) rotate(${rot.toFixed(0)}) scale(${s.toFixed(2)})">
       <path d="M0 0 Q11 -10 27 0 Q11 10 0 0 Z" fill="url(#${id}-vert)" stroke="${c.dark}" stroke-width=".9"/>
       <path d="M2 0 L24 0" stroke="${c.dark}" stroke-width="1" opacity=".55"/>
     </g>`;
  let leaves = "", berries = "";
  for (let i = 0; i < 8; i++) {
    const t = i / 7, s = 1.05 - t * 0.38;
    const aL = (78 + t * 158) * Math.PI / 180;          /* ramo esquerdo: base → topo */
    const aR = (102 - t * 158) * Math.PI / 180;         /* ramo direito espelhado */
    leaves += leaf(cx + r * Math.cos(aL), cy + r * Math.sin(aL), 78 + t * 158 + 52, s);
    leaves += leaf(cx + r * Math.cos(aR), cy + r * Math.sin(aR), 102 - t * 158 - 52, s);
    if (i % 2 === 0) {
      berries += `<circle cx="${(cx + (r - 7) * Math.cos(aL)).toFixed(1)}" cy="${(cy + (r - 7) * Math.sin(aL)).toFixed(1)}" r="2.6" fill="${c.light}" stroke="${c.dark}" stroke-width=".8"/>`;
      berries += `<circle cx="${(cx + (r - 7) * Math.cos(aR)).toFixed(1)}" cy="${(cy + (r - 7) * Math.sin(aR)).toFixed(1)}" r="2.6" fill="${c.light}" stroke="${c.dark}" stroke-width=".8"/>`;
    }
  }
  const arc = (a0, a1) => {
    const p0 = [cx + r * Math.cos(a0 * Math.PI / 180), cy + r * Math.sin(a0 * Math.PI / 180)];
    const p1 = [cx + r * Math.cos(a1 * Math.PI / 180), cy + r * Math.sin(a1 * Math.PI / 180)];
    return `M${p0[0].toFixed(1)} ${p0[1].toFixed(1)} A${r} ${r} 0 0 ${a1 > a0 ? 1 : 0} ${p1[0].toFixed(1)} ${p1[1].toFixed(1)}`;
  };
  return `<svg class="laurel" viewBox="0 0 120 120" aria-hidden="true">${metalDefs(id, c)}
    <path d="${arc(78, 236)}" fill="none" stroke="${c.deep}" stroke-width="2.4" stroke-linecap="round"/>
    <path d="${arc(102, -56)}" fill="none" stroke="${c.deep}" stroke-width="2.4" stroke-linecap="round"/>
    ${leaves}${berries}
    <path d="M60 104 L44 114 L48 102 Z" fill="url(#${id}-vert)" stroke="${c.dark}" stroke-width="1"/>
    <path d="M60 104 L76 114 L72 102 Z" fill="url(#${id}-vert)" stroke="${c.dark}" stroke-width="1"/>
    <circle cx="60" cy="104" r="5" fill="url(#${id}-body)" stroke="${c.dark}" stroke-width="1.2"/>
  </svg>`;
}
/* Banner no modelo do Flavio: foto real do prédio de vidro ao
   entardecer (banner-predio.jpg, recortada do modelo) na metade
   direita, arco dourado luminoso separando e ondas douradas no
   canto inferior esquerdo. O asset é referenciado pelo nome simples
   para funcionar em public/ local e na raiz publicada achatada. */
/* Logomarca oficial definida pelo Flavio em 2026-12-28
   (logo-ss-empreendimentos.png, fundo transparente extraído da arte
   azul-marinho): SS dourado 3D, Capital prateado, Prime dourado e
   EMPREENDIMENTOS fundidos
   ao fundo da tela, sem retângulo preto — por isso
   nenhum texto de nome acompanha a imagem (nada duplicado). A URL
   versionada vem do <link> do index; o nome simples é a reserva e
   funciona em public/ e na raiz achatada. */
function brandLogoUrl() {
  const link = document.querySelector("link[data-brand-logo]");
  return safeUrl(link && link.getAttribute("href"), "logo-ss-empreendimentos.png");
}
/* Luz dourada varrendo a logo (pedido do Flavio, 2026-12-14): uma
   cópia iluminada da própria logo por cima, recortada por uma faixa
   diagonal de máscara que atravessa o desenho — o brilho só aparece
   sobre o SS e as letras, nunca como faixa sobre o fundo. A cópia é
   decorativa (aria-hidden, alt vazio); quem lê a tela ouve só a logo
   de verdade. Ritmo e intensidade ficam no CSS (.logo-shine).
   Exceção (decisão do Flavio, 2026-12-15): a logo do card do
   dashboard no Painel fica ESTÁTICA, sem a luz — { static: true }
   devolve só a logo, sem a cópia animada. Menu lateral, tela de
   entrada, Modo TV e cartaz da Gamificação mantêm a animação. */
function brandLogoHtml(cls, opts) {
  const url = brandLogoUrl();
  const img = `<img class="${cls}" src="${esc(url)}" alt="${esc(companyName())}" width="880" height="579" decoding="async">`;
  if (opts && opts.static) return `<span class="logo-static">${img}</span>`;
  return `<span class="logo-shine">${img}<img class="logo-shine-copy" src="${esc(url)}" alt="" aria-hidden="true" width="880" height="579" decoding="async"></span>`;
}
function bannerPhotoUrl() {
  /* Seletor específico da foto do prédio: o <link> de preload de
     imagem do index é o da LOGO (data-brand-logo); buscar por
     rel=preload devolvia a logo e ela aparecia gigante e cortada
     na metade direita do banner, sobreposta ao slogan e aos
     botões do topo (foto do notebook do Flavio, 2026-12-16). */
  const link = document.querySelector("link[data-banner-photo]");
  return safeUrl(link && link.getAttribute("href"), "banner-predio.jpg");
}
function bannerArtHtml() {
  return `<div class="banner-photo" aria-hidden="true"><img src="${esc(bannerPhotoUrl())}" alt="" decoding="async"></div>
  <svg class="banner-arc" viewBox="0 0 1200 300" preserveAspectRatio="none" aria-hidden="true">
    <defs>
      <linearGradient id="banner-arc-gold" x1="0" y1="1" x2="1" y2="0">
        <stop offset="0" stop-color="#8a6d1c"/><stop offset=".45" stop-color="#f6dd8a"/>
        <stop offset=".72" stop-color="#fff3c4"/><stop offset="1" stop-color="#d4af37"/>
      </linearGradient>
      <linearGradient id="banner-wave-gold" x1="0" y1="0" x2="1" y2="0">
        <stop offset="0" stop-color="#6e5510"/><stop offset=".5" stop-color="#d4af37"/>
        <stop offset="1" stop-color="#f6dd8a" stop-opacity="0"/>
      </linearGradient>
    </defs>
    <path class="banner-arc-glow" d="M585 312 C640 190 760 78 905 -12" fill="none" stroke="#f2cf5c" stroke-width="16" stroke-linecap="round" opacity=".28"/>
    <path d="M585 312 C640 190 760 78 905 -12" fill="none" stroke="url(#banner-arc-gold)" stroke-width="5" stroke-linecap="round"/>
    <path d="M596 312 C650 196 766 88 902 -6" fill="none" stroke="#fff8dc" stroke-width="1.6" stroke-linecap="round" opacity=".85"/>
    <path d="M-10 262 C120 232 210 258 330 300 L-10 300 Z" fill="url(#banner-wave-gold)" opacity=".55"/>
    <path d="M-10 282 C110 256 230 276 360 300 L-10 300 Z" fill="#0a1428" opacity=".45"/>
    <path d="M-10 258 C130 226 225 254 345 300" fill="none" stroke="url(#banner-wave-gold)" stroke-width="3" opacity=".9"/>
    <path d="M-10 276 C120 250 245 272 375 300" fill="none" stroke="#f2cf5c" stroke-width="1.6" opacity=".55"/>
  </svg>`;
}
const MOON_ICON = `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20.6 14.2A8.8 8.8 0 1 1 9.8 3.4a7.2 7.2 0 1 0 10.8 10.8z" fill="#f2cf5c"/></svg>`;
const SUN_ICON = `<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="#f2cf5c" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="4.2" fill="#f2cf5c" stroke="none"/><path d="M12 2.5v2.6M12 18.9v2.6M2.5 12h2.6M18.9 12h2.6M5 5l1.8 1.8M17.2 17.2L19 19M19 5l-1.8 1.8M6.8 17.2L5 19"/></svg>`;
const PERSON_ICON = `<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="8" r="4" fill="#fff"/><path d="M4.5 20.5c1.2-3.6 4-5.4 7.5-5.4s6.3 1.8 7.5 5.4z" fill="#fff"/></svg>`;
const SOUND_ON_ICON = `<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="#f2cf5c" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 9.5v5h3.5L12 18.5v-13L7.5 9.5H4z" fill="#f2cf5c" stroke="none"/><path d="M15.5 9.2a4 4 0 0 1 0 5.6M18 6.8a7.4 7.4 0 0 1 0 10.4"/></svg>`;
const SOUND_OFF_ICON = `<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="#f2cf5c" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 9.5v5h3.5L12 18.5v-13L7.5 9.5H4z" fill="#f2cf5c" stroke="none"/><path d="M15.5 9.5l5 5M20.5 9.5l-5 5"/></svg>`;

/* ---------- API ---------- */
/* Identidade desta aba: o servidor exclui quem registrou/aprovou do
   broadcast ao vivo (essa aba já comemora localmente, sem duplicar). */
const CRM_TAB_ID = (window.crypto && crypto.randomUUID)
  ? crypto.randomUUID() : "tab-" + Date.now() + "-" + Math.random().toString(36).slice(2);
/* Geração de sessão: sobe a cada login/logout. Resposta assíncrona
   de uma geração velha (loadState, borderô, foto, TV) nunca repovoa
   a sessão seguinte, e 401 de pedido velho não derruba quem entrou
   depois no mesmo aparelho. */
let sessionGeneration = 0;
let localSessionEnded = false;
function beginLocalSession(user) {
  sessionGeneration++;
  localSessionEnded = false;
  S.user = user;
}
/* 401 centralizado: fora de login/primeiro acesso/bootstrap, qualquer
   chamada (conferência, assembleia, ficha, documentos, borderô...)
   encerra a sessão local uma única vez, sem loop. Pedido de geração
   velha não encerra a sessão atual. */
function handleUnauthorized(path, generation) {
  const pathname = String(path || "").split("?")[0];
  if (pathname === "/api/login" || pathname === "/api/setup"
    || pathname === "/api/bootstrap") return false;
  if (generation != null && generation !== sessionGeneration) return false;
  if (!S.user && localSessionEnded) return false;
  endLocalSession();
  return true;
}
async function api(path, opts) {
  const generation = sessionGeneration;
  const options = Object.assign({}, opts || {});
  /* Corpo objeto vira JSON aqui (2026-12-28): as chamadas do
     treinamento passavam body como objeto e o fetch mandava
     "[object Object]", que o servidor recusava como ilegível. */
  if (options.body != null && typeof options.body !== "string") {
    options.body = JSON.stringify(options.body);
  }
  let res;
  try {
    res = await fetch(path, Object.assign(
      { headers: { "Content-Type": "application/json", "X-CRM-Tab": CRM_TAB_ID } }, options));
  } catch (e) {
    throw new Error("Não consegui concluir agora. Confira sua conexão e tente de novo.");
  }
  let body = null;
  try { body = await res.json(); } catch (e) { /* resposta sem conteúdo legível */ }
  if (!res.ok) {
    const err = new Error((body && body.error) || "Não consegui concluir agora. Confira sua conexão e tente de novo.");
    err.status = res.status; err.missing = (body && body.missing) || null;
    if (res.status === 401) err.sessionEnded = handleUnauthorized(path, generation);
    throw err;
  }
  return body;
}
const post = (path, data) => api(path, { method: "POST", body: JSON.stringify(data || {}) });
const put = (path, data) => api(path, { method: "PUT", body: JSON.stringify(data || {}) });
const del = (path) => api(path, { method: "DELETE" });
/* Mensagem de erro para o usuário: nunca mostrar termo técnico
   (ex.: "leadId is not defined") na tela. Erro vindo do servidor já
   vem em português simples; qualquer outro vira aviso genérico. */
function userErrorMessage(err) {
  const msg = err && err.message ? String(err.message) : "";
  const technical = /is not defined|Cannot read|Cannot set|undefined|null|TypeError|ReferenceError|SyntaxError|Failed to fetch|Unexpected token|JSON|\bnull\b/i;
  if (msg && !technical.test(msg)) return msg;
  return "Não consegui concluir agora. Atualize a página e tente de novo.";
}

/* ---------- Toast e comemoração ---------- */
function toast(msg, isError) {
  const el = document.createElement("div");
  el.className = "toast " + (isError ? "error toast-error" : "toast-success");
  el.setAttribute("role", isError ? "alert" : "status");
  el.setAttribute("aria-live", isError ? "assertive" : "polite");
  const text = document.createElement("span");
  text.className = "toast-text";
  text.textContent = (isError ? "⚠ " : "✓ ") + msg;
  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "toast-close";
  closeBtn.textContent = "✕";
  closeBtn.setAttribute("aria-label", "Fechar aviso");
  closeBtn.style.cssText = "background:transparent;border:0;color:inherit;font:inherit;cursor:pointer;padding:2px 4px;margin-left:10px;flex:0 0 auto";
  el.style.display = "flex"; el.style.alignItems = "flex-start";
  el.appendChild(text); el.appendChild(closeBtn);
  $("#toast-root").appendChild(el);
  let timer = null, remaining = isError ? 6500 : 4200, started = Date.now();
  const arm = () => { started = Date.now(); timer = setTimeout(() => el.remove(), remaining); };
  const pause = () => { if (timer) { clearTimeout(timer); timer = null; remaining = Math.max(600, remaining - (Date.now() - started)); } };
  closeBtn.addEventListener("click", () => { if (timer) clearTimeout(timer); el.remove(); });
  el.addEventListener("mouseenter", pause);
  el.addEventListener("mouseleave", arm);
  el.addEventListener("focusin", pause);
  el.addEventListener("focusout", arm);
  arm();
}
/* Som real da comemoração: aplausos de pessoas comemorando + fogos de
   artifício E o motor da Corrida da Meta (gravações reais de fonte
   livre — fontes no README). Toca SÓ na comemoração: venda = arrancada
   curta, meta batida/1º lugar = largada completa, ultrapassagem na
   Corrida = carro passando rápido. Nada sintetizado, sem som a cada
   troca de tela do Modo TV e sem tocar em nenhuma outra tela. */
const CELEBRATION_SOUND_KEY = "ss-celebration-sound";
const CELEBRATION_SOUND_FILES = {
  sale: "celebration-sale.mp3", goal: "celebration-goal.mp3",
  launch: "race-launch.mp3", start: "race-start.mp3", pass: "race-pass.mp3",
};
const celebrationAudio = { sale: null, goal: null, launch: null, start: null, pass: null };
function celebrationSoundOn() {
  return prefGet(CELEBRATION_SOUND_KEY) !== "off"; /* ligado por padrão */
}
function celebrationSoundUrl(kind) {
  /* URL já versionada pelo servidor (?v=<hash>) no <link> do index;
     nome simples como reserva, igual ao banner-predio.jpg. */
  const link = document.querySelector(`link[data-celebration-sound="${kind}"]`);
  return (link && link.getAttribute("href")) || CELEBRATION_SOUND_FILES[kind] || CELEBRATION_SOUND_FILES.sale;
}
function celebrationAudioEl(kind) {
  if (!celebrationAudio[kind]) {
    const audio = new Audio(celebrationSoundUrl(kind));
    audio.preload = "auto";
    celebrationAudio[kind] = audio;
  }
  return celebrationAudio[kind];
}
/* Pré-carrega os áudios (depois do login) para tocar sem atraso. */
let celebrationSoundsPreloaded = false;
function preloadCelebrationSounds() {
  if (celebrationSoundsPreloaded || !celebrationSoundOn()) return;
  celebrationSoundsPreloaded = true;
  const load = () => {
    try { for (const kind of Object.keys(CELEBRATION_SOUND_FILES)) celebrationAudioEl(kind).load(); } catch (e) { /* sem áudio: comemoração segue visual */ }
  };
  /* Em idle: os ~500 KB de mp3 não competem com a primeira tela. */
  if (typeof requestIdleCallback === "function") requestIdleCallback(load, { timeout: 4000 });
  else setTimeout(load, 1500);
}
/* Destrava o áudio DENTRO do clique que dispara a ação (registrar venda
   de teste / aprovar venda): toca mudo e pausa na hora, para o play de
   verdade — depois da resposta do servidor — não cair no bloqueio de
   autoplay do navegador. */
let celebrationAudioUnlocked = false;
function unlockCelebrationSound() {
  if (!celebrationSoundOn() || celebrationAudioUnlocked) return;
  for (const kind of Object.keys(CELEBRATION_SOUND_FILES)) {
    try {
      const audio = celebrationAudioEl(kind);
      audio.muted = true;
      const p = audio.play();
      if (p && p.then) p.then(() => {
        audio.pause(); audio.currentTime = 0; audio.muted = false;
        celebrationAudioUnlocked = true; /* aparelho liberou o som */
      }).catch(() => { audio.muted = false; });
      else { audio.pause(); audio.muted = false; celebrationAudioUnlocked = true; }
    } catch (e) { /* navegador sem áudio: segue só o visual */ }
  }
}
/* Qualquer gesto no CRM destrava o som para a comemoração ao vivo
   chegar com aplausos; sem gesto, o navegador bloqueia autoplay e a
   festa aparece só visual (cartão + fogos), como deve ser. */
document.addEventListener("pointerdown", unlockCelebrationSound, { passive: true });
document.addEventListener("input", (e) => {
  if (e.target && e.target.id === "sim-text") {
    const c = document.getElementById("sim-count");
    if (c) c.textContent = e.target.value.length;
  }
  if (e.target && e.target.id === "roulette-spinner") {
    if (!rouletteDraft) rouletteDraft = { prizes: [], spinnerName: "", reason: "", durationSec: 20 };
    rouletteDraft.spinnerName = e.target.value;
    $$("[data-roulette-spinner]").forEach((el) => {
      el.textContent = e.target.value.trim() || "Quem vai girar?";
    });
  }
  if (e.target && e.target.id === "roulette-reason") {
    if (!rouletteDraft) rouletteDraft = { prizes: [], spinnerName: "", reason: "", durationSec: 20 };
    rouletteDraft.reason = e.target.value;
    $$("[data-roulette-reason]").forEach((el) => {
      el.textContent = "🏆 " + (e.target.value.trim() || ROULETTE_DEFAULT_REASON);
    });
    $$("[data-roulette-goal]").forEach((el) => {
      el.hidden = e.target.value.trim() !== ""
        && e.target.value.trim() !== ROULETTE_DEFAULT_REASON;
    });
  }
  if (e.target && e.target.id === "roulette-duration") {
    if (!rouletteDraft) rouletteDraft = { prizes: [], spinnerName: "", reason: "", durationSec: 20 };
    rouletteDraft.durationSec = e.target.value;
  }
  if (e.target && e.target.dataset && e.target.dataset.roulettePrize != null) {
    if (!rouletteDraft) rouletteDraft = { prizes: [], spinnerName: "", reason: "", durationSec: 20 };
    rouletteDraft.prizes[Number(e.target.dataset.roulettePrize)] = e.target.value;
  }
});
document.addEventListener("keydown", unlockCelebrationSound);
function playCelebrationSound(kind, remote, raceSound) {
  if (!celebrationSoundOn()) return;
  if (remote && !celebrationAudioUnlocked) return; /* autoplay bloqueado: só visual */
  /* Motor da Corrida junto dos aplausos/fogos, com os aplausos um
     pouco mais baixos para o conjunto não estourar o ouvido da sala. */
  const race = ["launch", "start", "pass"].includes(raceSound)
    ? raceSound : (kind === "sale" ? "launch" : "start");
  try {
    const audio = celebrationAudioEl(kind === "sale" ? "sale" : "goal");
    audio.muted = false;
    audio.volume = 0.75;
    audio.currentTime = 0;
    const p = audio.play();
    if (p && p.catch) p.catch(() => { /* autoplay bloqueado: cartão e fogos visuais já apareceram */ });
  } catch (e) { /* idem */ }
  try {
    const car = celebrationAudioEl(race);
    car.muted = false;
    car.volume = 0.9;
    car.currentTime = 0;
    const p = car.play();
    if (p && p.catch) p.catch(() => { /* idem: festa visual já apareceu */ });
  } catch (e) { /* idem */ }
}
function stopCelebrationSound() {
  for (const kind of Object.keys(CELEBRATION_SOUND_FILES)) {
    const audio = celebrationAudio[kind];
    if (audio) { try { audio.pause(); audio.currentTime = 0; } catch (e) { /* idem */ } }
  }
}
/* [celebration-fx:start] Fogos + chuva de confetes da comemoração.
   Canvas único, sem biblioteca: foguetes sobem e explodem em sequência
   (esfera, anel e salgueiro dourado) enquanto confetes dourados e
   coloridos caem girando. Venda ~8 s; meta/1º lugar/equipe ~12 s.
   Teto de partículas menor no celular e DPR limitado p/ não travar;
   fechar o cartão (botão, Esc ou clique fora) para tudo na hora. */
const CELEBRATION_FX = {
  saleMs: 8000,
  bigMs: 12000,
  colors: ["#d4af37", "#f2cf5c", "#ffe9a8", "#ffffff", "#2f6bff", "#1faa55", "#ff5a76", "#b07fe8"]
};
function celebrationFxPlan(big, width, lite) {
  /* Modo leve da TV (Flavio, 2026-12-30, 2ª rodada: "ainda está
     engasgando muito"): na smart TV modesta a festa da revelação
     é curta e enxuta — poucos confetes/fagulhas, DPR 1 — p/ a
     caixa abrir lisa. Notebook/celular seguem com a festa cheia. */
  if (lite) return { durationMs: 4500, maxConfetti: 70, maxSparks: 120,
    rocketEveryMs: 900, dprCap: 1, lite: true };
  const mobile = Number(width) > 0 && Number(width) < 640;
  return {
    durationMs: big ? CELEBRATION_FX.bigMs : CELEBRATION_FX.saleMs,
    maxConfetti: mobile ? (big ? 170 : 120) : (big ? 300 : 210),
    maxSparks: mobile ? (big ? 420 : 300) : (big ? 750 : 520),
    rocketEveryMs: mobile ? (big ? 620 : 780) : (big ? 480 : 640),
    dprCap: mobile ? 1.5 : 2
  };
}
/* [celebration-fx:end] */
let stopActiveCelebrationFx = null;
function celebrate(big, opts) {
  if (stopActiveCelebrationFx) stopActiveCelebrationFx();
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return () => {};
  const plan = celebrationFxPlan(big, window.innerWidth, !!(opts && opts.lite));
  const canvas = document.createElement("canvas");
  canvas.className = "celebration-fx";
  canvas.setAttribute("aria-hidden", "true");
  document.body.appendChild(canvas);
  const ctx = canvas.getContext("2d");
  if (!ctx) { canvas.remove(); return () => {}; }
  let W = 0, H = 0;
  const resize = () => {
    const dpr = Math.min(window.devicePixelRatio || 1, plan.dprCap);
    W = window.innerWidth; H = window.innerHeight;
    canvas.width = Math.round(W * dpr);
    canvas.height = Math.round(H * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  };
  resize();
  window.addEventListener("resize", resize);
  const rand = (a, b) => a + Math.random() * (b - a);
  const pick = () => CELEBRATION_FX.colors[Math.floor(Math.random() * CELEBRATION_FX.colors.length)];
  const rockets = [], sparks = [], confetti = [];
  let elapsed = 0, last = performance.now(), nextRocket = 0, confettiAcc = 0, raf = 0, stopped = false;

  function launchRocket() {
    const x = rand(W * 0.08, W * 0.92);
    rockets.push({
      x, y: H + 8, vx: rand(-26, 26),
      vy: -Math.sqrt(2 * 520 * rand(H * 0.52, H * 0.86)),
      targetY: rand(H * 0.12, H * 0.46),
      color: pick(), hueTrail: Math.random() < 0.55
    });
  }
  function explode(r) {
    const style = Math.random();
    const count = Math.round(plan.lite ? rand(22, 36) : rand(46, big ? 86 : 68));
    const baseSpeed = rand(150, big ? 300 : 250);
    for (let i = 0; i < count && sparks.length < plan.maxSparks; i++) {
      const angle = (i / count) * Math.PI * 2 + rand(-0.05, 0.05);
      const speed = style < 0.3
        ? baseSpeed * rand(0.92, 1.02) /* anel */
        : baseSpeed * Math.sqrt(Math.random()); /* esfera */
      sparks.push({
        x: r.x, y: r.y,
        vx: Math.cos(angle) * speed, vy: Math.sin(angle) * speed,
        life: 0, ttl: style >= 0.78 ? rand(1900, 2900) : rand(1100, 2000), /* salgueiro dura mais */
        size: rand(1.4, 2.8), color: Math.random() < 0.72 ? r.color : pick(),
        gravity: style >= 0.78 ? 62 : 118, twinkle: rand(0, Math.PI * 2)
      });
    }
    sparks.push({ x: r.x, y: r.y, vx: 0, vy: 0, life: 0, ttl: 260, size: rand(26, 40),
      color: r.color, gravity: 0, twinkle: 0, flash: true });
  }
  function spawnConfetti(burst) {
    if (confetti.length >= plan.maxConfetti) return;
    confetti.push({
      x: rand(-10, W + 10), y: burst ? rand(-H * 0.35, -12) : -14,
      vx: rand(-26, 26), vy: rand(58, 132),
      w: rand(6, 11), h: rand(9, 17),
      rot: rand(0, Math.PI * 2), vr: rand(-4.4, 4.4),
      sway: rand(0, Math.PI * 2), swaySpeed: rand(1.4, 3.2),
      shape: Math.random(), color: pick(), life: 0
    });
  }
  /* Chuva inicial já presente na abertura do cartão. */
  const initial = Math.round(plan.maxConfetti * (plan.lite ? 0.35 : 0.55));
  for (let i = 0; i < initial; i++) spawnConfetti(true);
  launchRocket(); setTimeout(() => { if (!stopped) launchRocket(); }, 260);

  function frame(now) {
    if (stopped) return;
    const dtMs = Math.min(now - last, 50); /* aba oculta não vira salto */
    last = now;
    elapsed += dtMs;
    const dt = dtMs / 1000;
    const raining = elapsed < plan.durationMs - 2200;
    if (raining) {
      confettiAcc += dt * (plan.lite ? 16 : big ? 46 : 34);
      while (confettiAcc >= 1) { confettiAcc -= 1; spawnConfetti(false); }
    }
    if (elapsed >= nextRocket && elapsed < plan.durationMs - 1800) {
      launchRocket();
      if (big && !plan.lite && Math.random() < 0.42) launchRocket(); /* salva dupla na festa grande */
      nextRocket = elapsed + plan.rocketEveryMs * rand(0.72, 1.3);
    }
    ctx.clearRect(0, 0, W, H);
    ctx.globalCompositeOperation = "lighter";
    for (let i = rockets.length - 1; i >= 0; i--) {
      const r = rockets[i];
      r.x += r.vx * dt; r.vy += 520 * dt; r.y += r.vy * dt;
      ctx.strokeStyle = r.hueTrail ? "#f2cf5c" : "#ffffff";
      ctx.globalAlpha = 0.9; ctx.lineWidth = 2.4; ctx.lineCap = "round";
      ctx.beginPath(); ctx.moveTo(r.x, r.y + 16); ctx.lineTo(r.x, r.y); ctx.stroke();
      if (r.vy >= -40 || r.y <= r.targetY) { rockets.splice(i, 1); explode(r); }
    }
    for (let i = sparks.length - 1; i >= 0; i--) {
      const s = sparks[i];
      s.life += dtMs;
      if (s.life >= s.ttl) { sparks.splice(i, 1); continue; }
      const fade = 1 - s.life / s.ttl;
      if (s.flash) {
        const g = ctx.createRadialGradient(s.x, s.y, 0, s.x, s.y, s.size);
        g.addColorStop(0, "rgba(255,246,213," + (0.55 * fade).toFixed(3) + ")");
        g.addColorStop(1, "rgba(255,246,213,0)");
        ctx.globalAlpha = 1; ctx.fillStyle = g;
        ctx.beginPath(); ctx.arc(s.x, s.y, s.size, 0, Math.PI * 2); ctx.fill();
        continue;
      }
      const px = s.x, py = s.y;
      const drag = Math.pow(0.32, dt);
      s.vx *= drag; s.vy = s.vy * drag + s.gravity * dt;
      s.x += s.vx * dt; s.y += s.vy * dt;
      s.twinkle += dt * 16;
      ctx.globalAlpha = Math.max(0, fade * (0.72 + 0.28 * Math.sin(s.twinkle)));
      ctx.strokeStyle = s.color; ctx.lineWidth = s.size; ctx.lineCap = "round";
      ctx.beginPath(); ctx.moveTo(px, py); ctx.lineTo(s.x, s.y); ctx.stroke();
    }
    ctx.globalCompositeOperation = "source-over";
    for (let i = confetti.length - 1; i >= 0; i--) {
      const c = confetti[i];
      c.life += dtMs;
      c.sway += c.swaySpeed * dt;
      c.x += (c.vx + Math.sin(c.sway) * 44) * dt;
      c.y += c.vy * dt;
      c.rot += c.vr * dt;
      if (c.y > H + 24 || c.x < -40 || c.x > W + 40) { confetti.splice(i, 1); continue; }
      const flip = Math.cos(c.rot); /* giro 3D do papelzinho */
      ctx.save();
      ctx.translate(c.x, c.y);
      ctx.rotate(Math.sin(c.rot) * 0.65);
      ctx.scale(Math.max(0.14, Math.abs(flip)), 1);
      ctx.globalAlpha = elapsed > plan.durationMs - 900
        ? Math.max(0, (plan.durationMs - elapsed) / 900) : 0.96;
      ctx.fillStyle = c.color;
      if (c.shape < 0.16) { ctx.beginPath(); ctx.arc(0, 0, c.w / 2, 0, Math.PI * 2); ctx.fill(); }
      else if (c.shape < 0.3) ctx.fillRect(-c.w / 3, -c.h, c.w / 1.5, c.h * 2); /* fita */
      else ctx.fillRect(-c.w / 2, -c.h / 2, c.w, c.h);
      ctx.restore();
    }
    ctx.globalAlpha = 1;
    if (elapsed >= plan.durationMs && !rockets.length && !sparks.length) { stop(); return; }
    raf = requestAnimationFrame(frame);
  }
  function stop() {
    if (stopped) return;
    stopped = true;
    cancelAnimationFrame(raf);
    window.removeEventListener("resize", resize);
    canvas.remove();
    if (stopActiveCelebrationFx === stop) stopActiveCelebrationFx = null;
  }
  stopActiveCelebrationFx = stop;
  raf = requestAnimationFrame(frame);
  return stop;
}
/* [celebration-messages:start] Mensagens motivacionais rotativas da
   comemoração: a cada venda fechada, uma mensagem diferente de força e
   parabéns — incluindo as 20 frases enviadas pelo Flavio e versículos de
   fé e coragem — para estimular o vendedor a vender ainda mais.
   {nome} vira o primeiro nome do vendedor. */
const CELEBRATION_MESSAGES = [
  { type: "motivacional", text: "Parabéns, {nome}! Você está no caminho certo para alcançar seus objetivos e seus sonhos." },
  { type: "motivacional", text: "Mais uma conquista, {nome}! Quem planta com fé, colhe com vitória." },
  { type: "motivacional", text: "Isso aí, {nome}! Cada venda é um passo a mais rumo à vida que você está construindo." },
  { type: "motivacional", text: "Você é fera, {nome}! Continue assim: disciplina hoje, liberdade amanhã." },
  { type: "motivacional", text: "Grande venda, {nome}! O sucesso gosta de quem não desiste. Bora para a próxima!" },
  { type: "motivacional", text: "Parabéns, {nome}! Seu esforço está virando resultado — e resultado vira legado." },
  { type: "motivacional", text: "Que orgulho, {nome}! Quem trabalha com propósito sempre colhe frutos." },
  { type: "motivacional", text: "Mais um cliente realizado graças a você, {nome}! Continue realizando sonhos." },
  { type: "motivacional", text: "Acredite, {nome}: você nasceu para vencer. Essa venda é só o começo." },
  { type: "motivacional", text: "Foco, fé e ação, {nome}! É assim que se bate meta e se muda de vida." },
  { type: "motivacional", text: "Cada venda é um passo mais perto do seu sonho." },
  { type: "motivacional", text: "Não venda apenas por dinheiro, venda pela vida que deseja construir." },
  { type: "motivacional", text: "Seu próximo objetivo começa com a atitude de hoje." },
  { type: "motivacional", text: "Aquele carro que você deseja começa com uma decisão." },
  { type: "motivacional", text: "Sua casa própria começa com dedicação e persistência." },
  { type: "motivacional", text: "Quem tem propósito não desiste diante dos obstáculos." },
  { type: "motivacional", text: "Grandes conquistas são construídas com pequenas vitórias diárias." },
  { type: "motivacional", text: "Seu esforço de hoje será motivo de orgulho amanhã." },
  { type: "motivacional", text: "Não espere a oportunidade aparecer. Seja a oportunidade!" },
  { type: "motivacional", text: "Você nasceu para conquistar, não para desistir." },
  { type: "motivacional", text: "Cada cliente atendido pode representar uma nova conquista." },
  { type: "motivacional", text: "Trabalhe em silêncio e deixe seus resultados falarem." },
  { type: "motivacional", text: "Sua família merece conhecer o resultado da sua dedicação." },
  { type: "motivacional", text: "O sonho é seu, a responsabilidade de realizá-lo também." },
  { type: "motivacional", text: "Acredite no seu potencial e faça acontecer." },
  { type: "motivacional", text: "Não existe conquista extraordinária sem esforço extraordinário." },
  { type: "motivacional", text: "Sua meta não é apenas um número, é um sonho esperando para acontecer." },
  { type: "motivacional", text: "Transforme comissão em patrimônio e trabalho em liberdade." },
  { type: "motivacional", text: "Deus abençoa o trabalho feito com dedicação e honestidade." },
  { type: "motivacional", text: "A próxima venda pode mudar o rumo da sua história!" },
  { type: "versiculo", text: "Sê forte e corajoso; não temas, nem te espantes, porque o Senhor, teu Deus, é contigo por onde quer que andares.", ref: "Josué 1:9" },
  { type: "versiculo", text: "Tudo posso naquele que me fortalece.", ref: "Filipenses 4:13" },
  { type: "versiculo", text: "Não temas, porque eu sou contigo; não te assombres, porque eu sou teu Deus; eu te fortaleço, e te ajudo, e te sustento com a destra da minha justiça.", ref: "Isaías 41:10" },
  { type: "versiculo", text: "Entrega o teu caminho ao Senhor; confia nele, e ele tudo fará.", ref: "Salmos 37:5" },
  { type: "versiculo", text: "Confia ao Senhor as tuas obras, e teus pensamentos serão estabelecidos.", ref: "Provérbios 16:3" },
  { type: "versiculo", text: "O Senhor é quem vai adiante de ti; ele será contigo, não te deixará, nem te desamparará; não temas, nem te espantes.", ref: "Deuteronômio 31:8" },
  { type: "versiculo", text: "Conceda-te conforme o teu coração e cumpra todo o teu desígnio.", ref: "Salmos 20:4" },
  { type: "versiculo", text: "Esforçai-vos, e ele fortalecerá o vosso coração, vós todos que esperais no Senhor.", ref: "Salmos 31:24" }
];
/* Sorteia uma mensagem sem repetir a última mostrada neste aparelho.
   lastIndex: índice anterior (-1/ausente se nenhum); random: injetável p/ teste. */
function pickCelebrationMessage(lastIndex, random) {
  const total = CELEBRATION_MESSAGES.length;
  const rand = typeof random === "function" ? random : Math.random;
  let index = Math.floor(rand() * total);
  if (index < 0) index = 0;
  if (index >= total) index = total - 1;
  if (total > 1 && index === lastIndex) index = (index + 1) % total;
  return { index, message: CELEBRATION_MESSAGES[index] };
}
/* [celebration-messages:end] */
const CELEBRATION_MSG_KEY = "sscp-celebration-msg";
function nextCelebrationMessage() {
  let last = -1;
  try {
    const saved = Number(localStorage.getItem(CELEBRATION_MSG_KEY));
    if (Number.isInteger(saved)) last = saved;
  } catch { /* localStorage indisponível: sorteia sem memória */ }
  const picked = pickCelebrationMessage(last);
  try { localStorage.setItem(CELEBRATION_MSG_KEY, String(picked.index)); } catch { /* idem */ }
  return picked.message;
}
/* Retrato do campeão da festa (pedido do Flavio em 2026-12-13):
   foto real cadastrada do vendedor GRANDE em moldura dourada, coroa
   em cima, louros em volta e troféu levantado no canto — aparece no
   cartão em todas as telas online e por cima do Modo TV. Sem foto
   cadastrada, as iniciais elegantes ocupam a mesma moldura. */
function celebrationHeroHtml(opts) {
  const seller = opts.sellerId ? sellerById(opts.sellerId) : null;
  const photo = safeUrl(opts.sellerPhoto || (seller && seller.photo)) || null;
  const name = opts.sellerName || (seller && seller.name) || "Vendedor";
  return `<div class="celebration-hero" aria-hidden="true">
    <span class="celebration-hero-crown">${crownSvg("celebration-crown")}</span>
    <span class="celebration-hero-laurel">${laurelSvg("gold")}</span>
    <span class="celebration-hero-frame">${photo
      ? `<img src="${esc(photo)}" alt="">`
      : `<span class="celebration-hero-initials">${esc(initials(name))}</span>`}</span>
    <span class="celebration-hero-trophy">${trophySvg("gold")}</span>
  </div>`;
}
/* Cartão de parabéns da comemoração (venda aprovada / venda de teste).
   kind: "sale" | "goal" (bateu meta) | "first" (assumiu o 1º lugar). */
let activeCelebrationClose = null; /* fechamento normal da festa aberta */
function celebrationCard(opts) {
  const kind = opts.kind || "sale";
  const titles = {
    sale: "🎉 Parabéns! Venda fechada!",
    goal: "🏆 META BATIDA!",
    first: "👑 1º LUGAR!",
    team: "🏆 EQUIPE NO 1º LUGAR!"
  };
  const old = document.querySelector(".celebration-overlay");
  if (old) { if (stopActiveCelebrationFx) stopActiveCelebrationFx(); old.remove(); }
  const msg = nextCelebrationMessage();
  const firstName = String(opts.sellerName || "Vendedor").trim().split(/\s+/)[0] || "Vendedor";
  const msgText = msg.text.replace("{nome}", firstName);
  const overlay = document.createElement("div");
  overlay.className = "celebration-overlay";
  const returnFocus = document.activeElement;
  overlay.innerHTML = `<div class="celebration-card ${kind !== "sale" ? "big" : ""}" role="alertdialog" aria-modal="true" aria-labelledby="celebration-title" aria-describedby="celebration-text">
    ${opts.isTest ? `<span class="badge badge-test">🧪 VENDA DE TESTE</span>` : ""}
    <div class="celebration-title" id="celebration-title">${titles[kind] || titles.sale}</div>
    <blockquote class="celebration-message${msg.type === "versiculo" ? " verse" : ""}">
      <p>${msg.type === "versiculo" ? `“${esc(msgText)}”` : esc(msgText)}</p>
      ${msg.ref ? `<cite>— ${esc(msg.ref)}</cite>` : ""}
    </blockquote>
    ${celebrationHeroHtml(opts)}
    <p class="celebration-text" id="celebration-text"><strong class="celebration-seller">${esc(opts.sellerName || "Vendedor")}</strong> fechou uma venda de
      <strong class="celebration-value">${fmtMoney(opts.value)}</strong>${opts.teamName ? ` pela equipe <strong>${esc(opts.teamName)}</strong>` : ""}!</p>
    ${opts.detail ? `<p class="celebration-detail">${esc(opts.detail)}</p>` : ""}
    ${opts.isTest ? `<p class="celebration-test-note">Isto é só um teste da Gamificação. Exclua a venda de teste depois, na aba Vendas.</p>` : ""}
    <button class="btn btn-gold" data-celebration-close>Continuar vendendo</button>
  </div>`;
  document.body.appendChild(overlay);
  /* Festa aberta: página atrás sem rolagem (sem barra lateral). */
  document.body.classList.add("celebration-open");
  const stopCelebrationFx = celebrate(kind !== "sale");
  playCelebrationSound(kind, !!opts.remote, opts.raceSound);
  let remaining = kind === "sale" ? 9000 : 12000, started = Date.now(), timer = null, hovering = false;
  /* Teto da pausa por hover/foco/toque: a festa não segura a fila por
     mais de 20 s pausada (somando todas as pausas); depois retoma e
     fecha no tempo restante, mesmo com o mouse ainda em cima. */
  const MAX_PAUSE_MS = 20000;
  let pausedTotalMs = 0, pauseStartedAt = null, pauseCapTimer = null;
  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    if (activeCelebrationClose === close) activeCelebrationClose = null;
    if (timer) clearTimeout(timer);
    if (pauseCapTimer) clearTimeout(pauseCapTimer);
    document.removeEventListener("keydown", onCelebrationKey, true);
    stopCelebrationSound(); stopCelebrationFx(); overlay.remove();
    /* Restaura a rolagem da página, salvo se outra festa já abriu. */
    if (!document.querySelector(".celebration-overlay"))
      document.body.classList.remove("celebration-open");
    if (returnFocus && returnFocus.isConnected && typeof returnFocus.focus === "function")
      returnFocus.focus({ preventScroll: true });
    if (typeof opts.onClose === "function") opts.onClose();
  };
  const arm = () => {
    if (timer || hovering || !overlay.isConnected) return;
    started = Date.now();
    timer = setTimeout(close, remaining);
  };
  const pause = () => {
    if (hovering || closed || pausedTotalMs >= MAX_PAUSE_MS) return;
    hovering = true;
    pauseStartedAt = Date.now();
    if (timer) { clearTimeout(timer); timer = null; remaining = Math.max(800, remaining - (Date.now() - started)); }
    pauseCapTimer = setTimeout(() => {
      pauseCapTimer = null;
      pausedTotalMs = MAX_PAUSE_MS;
      pauseStartedAt = null;
      hovering = false;
      arm();
    }, Math.max(0, MAX_PAUSE_MS - pausedTotalMs));
  };
  const resume = () => {
    if (!hovering) return;
    hovering = false;
    if (pauseStartedAt != null) pausedTotalMs += Date.now() - pauseStartedAt;
    pauseStartedAt = null;
    if (pauseCapTimer) { clearTimeout(pauseCapTimer); pauseCapTimer = null; }
    arm();
  };
  const onCelebrationKey = (e) => {
    if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(); }
    else if (e.key === "Tab") { e.preventDefault(); closeBtn.focus({ preventScroll: true }); }
  };
  const closeBtn = overlay.querySelector("[data-celebration-close]");
  closeBtn.addEventListener("click", close);
  overlay.addEventListener("click", (e) => { if (e.target === overlay) close(); });
  overlay.addEventListener("mouseenter", pause);
  overlay.addEventListener("mouseleave", resume);
  overlay.addEventListener("touchstart", pause, { passive: true });
  overlay.addEventListener("touchend", resume, { passive: true });
  overlay.addEventListener("touchcancel", resume, { passive: true });
  let focusPauseArmed = false; /* foco inicial programático não pausa */
  overlay.addEventListener("focusin", () => { if (focusPauseArmed) pause(); });
  overlay.addEventListener("focusout", resume);
  document.addEventListener("keydown", onCelebrationKey, true);
  activeCelebrationClose = close;
  arm();
  setTimeout(() => {
    closeBtn.focus({ preventScroll: true });
    setTimeout(() => { focusPauseArmed = true; }, 50);
  }, 60);
}
/* Decide a celebração comparando o estado antes/depois da venda aprovada. */
function saleCelebrationKind(before, after, sellerId) {
  const bRank = (before && before.ranking) || [];
  const aRank = (after && after.ranking) || [];
  const bSeller = bRank.find((r) => r.sellerId === sellerId);
  const aSeller = aRank.find((r) => r.sellerId === sellerId);
  /* Ultrapassagem na Corrida da Meta (posição = % da meta, valor
     desempata — mesma ordem da pista): decide o som de carro passando
     quando o servidor não mandou o raceSound pronto. */
  const racePosOf = (rows, id, key) => {
    const idx = raceOrder(rows).findIndex((r) => r[key] === id);
    return idx < 0 ? null : idx + 1;
  };
  const raceBefore = racePosOf(bRank, sellerId, "sellerId");
  const raceAfter = racePosOf(aRank, sellerId, "sellerId");
  const bTeamRows = (before && before.teamRanking) || [];
  const aTeamRows = (after && after.teamRanking) || [];
  const sellerTeamId0 = aSeller ? aSeller.teamId : null;
  const teamRaceBefore = sellerTeamId0 ? racePosOf(bTeamRows, sellerTeamId0, "teamId") : null;
  const teamRaceAfter = sellerTeamId0 ? racePosOf(aTeamRows, sellerTeamId0, "teamId") : null;
  const overtook = !!((raceBefore && raceAfter && raceAfter < raceBefore)
    || (teamRaceBefore && teamRaceAfter && teamRaceAfter < teamRaceBefore));
  const race = (kind) => ({
    raceSound: kind !== "sale" ? "start" : (overtook ? "pass" : "launch"),
    overtook, racePosition: raceAfter,
  });
  const wasFirst = bRank[0] && bRank[0].sellerId === sellerId && bRank[0].total > 0;
  const isFirst = aRank[0] && aRank[0].sellerId === sellerId && aRank[0].total > 0;
  if (isFirst && !wasFirst) return { kind: "first", ...race("first"), detail: `${aSeller ? aSeller.name : "O vendedor"} assumiu o 1º lugar do ciclo com ${fmtMoney(aSeller ? aSeller.total : 0)} vendidos!` };
  const bDash = (before && before.dashboard) || {};
  const aDash = (after && after.dashboard) || {};
  if (aDash.goal > 0 && bDash.approvedTotal < aDash.goal && aDash.approvedTotal >= aDash.goal)
    return { kind: "goal", ...race("goal"), detail: `A meta da empresa de ${fmtMoney(aDash.goal)} foi batida: ${fmtMoney(aDash.approvedTotal)} vendidos no mês!` };
  if (aSeller && aSeller.goal > 0 && (!bSeller || bSeller.total < aSeller.goal) && aSeller.total >= aSeller.goal)
    return { kind: "goal", ...race("goal"), detail: `${aSeller.name} bateu a meta individual de ${fmtMoney(aSeller.goal)} (${fmtPct(aSeller.goalPct)})!` };
  const bTeams = (before && before.teamRanking) || [];
  const aTeams = (after && after.teamRanking) || [];
  const sellerTeamId = aSeller ? aSeller.teamId : null;
  if (sellerTeamId && aTeams[0] && aTeams[0].teamId === sellerTeamId && aTeams[0].total > 0
      && !(bTeams[0] && bTeams[0].teamId === sellerTeamId && bTeams[0].total > 0))
    return { kind: "team", ...race("team"), detail: `A equipe ${aTeams[0].name} assumiu o 1º lugar entre as equipes com ${fmtMoney(aTeams[0].total)}!` };
  if (sellerTeamId) {
    const bTeam = bTeams.find((x) => x.teamId === sellerTeamId);
    const aTeam = aTeams.find((x) => x.teamId === sellerTeamId);
    if (aTeam && aTeam.goal > 0 && (!bTeam || bTeam.total < aTeam.goal) && aTeam.total >= aTeam.goal)
      return { kind: "goal", ...race("goal"), detail: `A equipe ${aTeam.name} bateu a meta de ${fmtMoney(aTeam.goal)} (${fmtPct(aTeam.goalPct)})!` };
  }
  return { kind: "sale", ...race("sale"), detail: overtook && raceAfter
    ? `🏎️ Ultrapassagem na Corrida da Meta: ${aSeller ? aSeller.name : "O vendedor"} agora é o ${raceAfter}º da pista!` : "" };
}

/* ---------- Comemoração ao vivo (todos online) ----------
   SSE do servidor: venda aprovada/teste chega em todas as telas
   abertas com fogos, cartão e som (som só se o aparelho já
   desbloqueou áudio). Fila: uma festa por vez, sem duplicar
   (id do evento) e sem repetir ao atualizar a página (cursor
   live.celebrationSeq vindo do /api/state). Dashboard, ranking e
   Corrida atualizam sozinhos, sem atropelar modal/formulário. */
const seenCelebrations = new Set();
/* Ultrapassagem nova com o CRM aberto vira toast uma vez só (o
   cartão no Painel fica até marcar como lida). Na abertura, as
   não lidas só semeiam o conjunto: quem avisa é o cartão. */
const seenRankNotifications = new Set();
let rankNotificationsSeeded = false;
const celebrationQueue = [];
let celebrationOpen = false;
/* Festa velha demais não comemora: mesmo limite do replay de 2 min
   do servidor. Vale p/ evento que chegou atrasado e p/ fila que
   esperou atrás de outra festa/hover por minutos. */
const CELEBRATION_MAX_AGE_MS = 2 * 60 * 1000;
function celebrationEventTime(opts) {
  const at = opts.at || opts.createdAt || null;
  const parsed = at ? Date.parse(at) : NaN;
  return Number.isFinite(parsed) ? parsed : (opts.enqueuedAt || Date.now());
}
function enqueueCelebration(opts) {
  if (opts.eventId != null) {
    if (seenCelebrations.has(opts.eventId)) return;
    seenCelebrations.add(opts.eventId);
    if (seenCelebrations.size > 100) seenCelebrations.delete(seenCelebrations.values().next().value);
  }
  const stamped = { ...opts, enqueuedAt: Date.now() };
  if (Date.now() - celebrationEventTime(stamped) > CELEBRATION_MAX_AGE_MS) return;
  celebrationQueue.push(stamped);
  pumpCelebrationQueue();
}
function pumpCelebrationQueue() {
  if (celebrationOpen) return;
  while (celebrationQueue.length
    && Date.now() - celebrationEventTime(celebrationQueue[0]) > CELEBRATION_MAX_AGE_MS)
    celebrationQueue.shift(); /* descarta venda antiga, sem comemorar */
  if (!celebrationQueue.length) return;
  const next = celebrationQueue.shift();
  celebrationOpen = true;
  celebrationCard({
    ...next,
    onClose: () => {
      celebrationOpen = false;
      pumpCelebrationQueue();
      tryLiveRefresh();
    },
  });
}
let liveSource = null;
let liveSeq = null;
let liveReconnectTimer = null;
let liveReconnectDelayMs = 3000;
let liveRefreshPending = false;
let liveRefreshTimer = null;
function scheduleLiveRefresh() {
  liveRefreshPending = true;
  tryLiveRefresh();
}
/* Descritor do foco p/ restaurar após o refresh ao vivo: botão/link
   focado não perde o lugar quando a tela redesenha atrás da festa. */
function captureFocusDescriptor() {
  const el = document.activeElement;
  const app = $("#app");
  if (!el || el === document.body || !app || !app.contains(el)) return null;
  if (/^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName || "")) return null;
  if (el.id) return "#" + CSS.escape(el.id);
  const action = el.dataset && el.dataset.action;
  if (!action) return null;
  let selector = `[data-action="${CSS.escape(action)}"]`;
  for (const key of ["tab", "id", "list", "period", "installment"])
    if (el.dataset[key] != null)
      selector += `[data-${key}="${CSS.escape(el.dataset[key])}"]`;
  return selector;
}
function tryLiveRefresh() {
  if (!S.user) { liveRefreshPending = false; return; }
  if (!liveRefreshPending || liveRefreshTimer) return;
  /* Campo focado segura o refresh mesmo durante a festa: o rascunho
     da grade sobrevive ao re-render, mas o foco de quem digita não
     pode ser roubado no meio da digitação. */
  const editing = document.activeElement
    && /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName || "");
  const modalOpen = !!document.querySelector("#modal-root .modal");
  if (editing || modalOpen) {
    /* Não atropela quem está digitando/conferindo: tenta de novo já já. */
    liveRefreshTimer = setTimeout(() => { liveRefreshTimer = null; tryLiveRefresh(); }, 2000);
    return;
  }
  liveRefreshPending = false;
  const y = window.scrollY;
  const focusSelector = captureFocusDescriptor();
  const generation = sessionGeneration;
  refresh(true)
    .then(() => {
      if (generation !== sessionGeneration || !S.user) return;
      window.scrollTo(0, y);
      /* Só restaura se o redesenho jogou o foco no corpo: se a
         pessoa já focou outra coisa, não rouba de volta. */
      if (focusSelector && (!document.activeElement
          || document.activeElement === document.body)) {
        const again = $(focusSelector);
        if (again && typeof again.focus === "function")
          again.focus({ preventScroll: true });
      }
    })
    .catch(() => { /* próxima festa/refresh manual recupera */ });
}
function scheduleLiveReconnect() {
  /* Reconexão manual só quando o EventSource fechou de vez (CLOSED):
     enquanto ele tenta sozinho (CONNECTING), não duplicar conexão.
     Backoff dobra até 30 s e zera quando o servidor diz hello. */
  if (liveReconnectTimer || !S.user) return;
  const delay = liveReconnectDelayMs;
  liveReconnectDelayMs = Math.min(30000, liveReconnectDelayMs * 2);
  liveReconnectTimer = setTimeout(() => {
    liveReconnectTimer = null;
    if (S.user) connectLive();
  }, delay);
}
function connectLive() {
  if (!S.user || typeof EventSource === "undefined") return;
  disconnectLive();
  const since = liveSeq == null ? "" : "&since=" + encodeURIComponent(liveSeq);
  const source = new EventSource("/api/events?tab=" + encodeURIComponent(CRM_TAB_ID) + since);
  liveSource = source;
  source.addEventListener("hello", (ev) => {
    liveReconnectDelayMs = 3000; /* conectou: backoff volta ao início */
    try {
      const data = JSON.parse(ev.data);
      if (liveSeq == null && Number.isInteger(data.seq)) liveSeq = data.seq;
    } catch (e) { /* hello inválido: segue conectado */ }
  });
  source.addEventListener("roulette", (ev) => {
    let data = null;
    try { data = JSON.parse(ev.data); } catch (e) { return; }
    if (!data || !S.user) return;
    applyRouletteState(data, false);
    if (S.tab === "premiacao" && isGestor() && !rouletteSpinning()) {
      rouletteManager = null; ensureRouletteManager();
    }
  });
  source.addEventListener("celebration", (ev) => {
    let data = null;
    try { data = JSON.parse(ev.data); } catch (e) { return; }
    if (!data || !S.user) return;
    if (Number.isInteger(data.id)) liveSeq = Math.max(liveSeq || 0, data.id);
    enqueueCelebration({
      eventId: data.id, kind: data.kind, detail: data.detail,
      isTest: !!data.isTest, sellerName: data.sellerName,
      sellerId: data.sellerId || null, sellerPhoto: data.sellerPhoto || null,
      teamName: data.teamName, value: data.value, remote: true,
      raceSound: data.raceSound, overtook: !!data.overtook, at: data.at || null,
    });
    scheduleLiveRefresh(); /* dashboard/ranking/Corrida ao vivo */
  });
  source.onerror = () => {
    if (source !== liveSource) return; /* fonte antiga já substituída */
    if (!S.user) { disconnectLive(); return; }
    /* CONNECTING: o navegador reconecta sozinho (com Last-Event-ID).
       CLOSED: ele desistiu — agenda a reconexão manual com backoff. */
    const closedState = typeof EventSource !== "undefined" ? EventSource.CLOSED : 2;
    if (source.readyState === closedState) {
      liveSource = null;
      scheduleLiveReconnect();
    }
  };
}
/* Encerramento local único (M2/B10): logout e sessão expirada
 * (401) limpam a tela do mesmo jeito — estado com clientes/
 * comissões, modal aberto (ficha com CPF), última impressão,
 * festa na fila, filtros e simulação do usuário anterior não
 * ficam visíveis nem herdados por quem sentar no aparelho. */
function endLocalSession() {
  if (localSessionEnded && !S.user) return; /* uma vez só, sem loop */
  localSessionEnded = true;
  sessionGeneration++; /* respostas em voo da sessão velha caducam */
  loadStateSeq++;
  exitTvMode();
  disconnectLive(true);
  liveRefreshPending = false;
  if (liveRefreshTimer) { clearTimeout(liveRefreshTimer); liveRefreshTimer = null; }
  /* Festa fecha pelo caminho normal: para fogos/som, remove
     body.celebration-open e o listener de teclado, zera a fila —
     a próxima venda após novo login comemora sem recarregar. */
  celebrationQueue.length = 0;
  if (activeCelebrationClose) activeCelebrationClose();
  celebrationOpen = false;
  stopCelebrationSound();
  if (stopActiveCelebrationFx) stopActiveCelebrationFx();
  const overlay = document.querySelector(".celebration-overlay");
  if (overlay) overlay.remove();
  document.body.classList.remove("celebration-open");
  seenCelebrations.clear();
  seenRankNotifications.clear();
  rankNotificationsSeeded = false;
  liveSeq = null;
  const toastRoot = $("#toast-root");
  if (toastRoot) toastRoot.innerHTML = "";
  if (typeof closeModal === "function") closeModal(true, { skipHook: true });
  const printRoot = $("#print-root");
  if (printRoot) printRoot.innerHTML = "";
  document.body.classList.remove("printing-ficha", "printing-bordero");
  S.user = null; S.data = null; S.tab = "painel";
  S.month = todaySP().slice(0, 7);
  S.leadSearch = ""; S.leadStage = ""; S.leadSegment = ""; S.leadSeller = ""; S.leadSource = ""; S.saleSource = "";
  S.comSeller = ""; S.comTeam = ""; S.comAdm = ""; S.comCode = ""; S.comStatus = "";
  S.comPeriod = "semana"; S.comWeek = todaySP();
  S.borSeller = ""; S.borTeam = ""; S.borAdm = ""; S.borCode = ""; S.borStatus = "";
  S.borPeriod = "semana"; S.borWeek = todaySP();
  S.paySeller = ""; S.payPeriod = "semana"; S.payWeek = todaySP();
  S.borderoData = null; S.folhaData = null; S.borderoKey = ""; S.folhaKey = "";
  S.payrollMonth = shiftMonth(todaySP().slice(0, 7), -1);
  S.payrollData = null; S.payrollKey = "";
  S.simSeller = ""; S.simAdm = ""; S.simSegment = "imoveis"; S.simCode = "4";
  S.simCard = 350000; S.simSoldMonth = 350000; S.simSoldLinear = 0; S.simDate = todaySP();
  S.borderoError = ""; S.borderoOverride = "";
  S.pubPeriod = "dia"; S.pubDetailSeller = ""; S.pubFormSeller = "";
  S.premPeriodo = "mes"; S.premRef = todaySP().slice(0, 7);
  S.premData = null; S.premKey = ""; S.premError = "";
  stopRoulettePresence(true); /* sair da sessão libera a TV p/ o rodízio */
  rouletteManager = null; roulettePublic = null; rouletteDraft = null;
  rouletteSpin = null; rouletteHoldUntil = 0; rouletteManagerActiveUntil = 0;
  stopRouletteTvPoll(); rouletteHumStop(); rouletteCrowdStop();
  if (rouletteRaf) { cancelAnimationFrame(rouletteRaf); rouletteRaf = 0; }
  S.pubFormDate = todaySP(); S.pubPauseSeller = ""; S.pubPauseDate = todaySP();
  commissionDrafts.clear(); reviewDrafts.clear();
  pubDrafts.clear(); pubPauseDrafts.clear(); repasseDrafts.clear();
  for (const key of Object.keys(listLimits)) delete listLimits[key];
  dataIndexCache = { data: null, index: null };
  invalidateBordero();
  borderoFetchedAt = 0;
  renderAuth(false);
}
function disconnectLive(resetBackoff) {
  if (liveReconnectTimer) { clearTimeout(liveReconnectTimer); liveReconnectTimer = null; }
  if (resetBackoff) liveReconnectDelayMs = 3000;
  if (liveSource) { try { liveSource.close(); } catch (e) { /* já fechou */ } liveSource = null; }
}

/* ---------- Ajudantes de dados ---------- */
const D = () => S.data;
/* Índices do estado atual: montar uma vez por /api/state e reusar em
   todas as listas (antes cada cartão varria sellers/leads/documents
   inteiros — com a base crescendo, a troca de aba travava). */
let dataIndexCache = { data: null, index: null };
function dataIndex() {
  const d = D();
  if (!d) return { sellers: new Map(), teams: new Map(), leads: new Map(), sales: new Map(), adms: new Map(), docsByLead: new Map(), activityCount: new Map() };
  if (dataIndexCache.data === d) return dataIndexCache.index;
  const byId = (rows) => new Map((rows || []).map((r) => [r.id, r]));
  const docsByLead = new Map();
  for (const doc of d.documents || []) {
    let perLead = docsByLead.get(doc.leadId);
    if (!perLead) { perLead = new Map(); docsByLead.set(doc.leadId, perLead); }
    if (!perLead.has(doc.category)) perLead.set(doc.category, doc);
  }
  const activityCount = new Map();
  for (const a of d.activities || []) if (a.leadId) activityCount.set(a.leadId, (activityCount.get(a.leadId) || 0) + 1);
  const index = {
    sellers: byId(d.sellers), teams: byId(d.teams), leads: byId(d.leads),
    sales: byId(d.sales), adms: byId(d.administradoras), docsByLead, activityCount,
  };
  dataIndexCache = { data: d, index };
  return index;
}
const sellerById = (id) => dataIndex().sellers.get(id) || null;
const teamById = (id) => dataIndex().teams.get(id) || null;
const leadById = (id) => dataIndex().leads.get(id) || null;
const saleById = (id) => dataIndex().sales.get(id) || null;
const admById = (id) => dataIndex().adms.get(id) || null;
const sellerName = (id) => { const s = sellerById(id); return s ? s.name : "—"; };
const isGestor = () => S.user && S.user.role === "gestor";
const isAdmin = () => S.user && S.user.role === "administrativo";
const canReview = () => isGestor() || isAdmin();
function avatarHtml(person, cls) {
  const photo = safeUrl(person && (person.photo || person.logo)) || null;
  const name = person ? person.name : "?";
  return `<span class="avatar ${cls || ""}">${photo ? `<img src="${esc(photo)}" alt="Foto de ${esc(name)}">` : esc(initials(name))}</span>`;
}
/* Preferência do aparelho: tema (guardado no navegador). Sem escolha
   salva, segue o modo claro/escuro do próprio aparelho. */
function prefGet(key) {
  try { return localStorage.getItem(key); } catch (e) { return null; }
}
function prefSet(key, value) {
  try { localStorage.setItem(key, value); } catch (e) { /* sem armazenamento: vale só nesta sessão */ }
}
function isDarkTheme() {
  const saved = prefGet("ss-theme");
  if (saved) return saved === "dark";
  return !!(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
}
/* users[] pode vir sem photo quando há sellerId: a foto é a do vendedor vinculado. */
function userPhoto(u) {
  if (!u) return null;
  if (u.photo) return u.photo;
  const seller = u.sellerId && S.data ? sellerById(u.sellerId) : null;
  return seller ? seller.photo : null;
}
const canWrite = () => !isAdmin(); /* administrativo só lê e revisa */
function applyTheme() { document.body.classList.toggle("dark", isDarkTheme()); }
function emptyState(title, text, iconName, actionHtml) {
  return `<div class="empty">${icon(iconName || "painel")}<strong>${esc(title)}</strong><p>${esc(text)}</p>${actionHtml || ""}</div>`;
}
const ctaTab = (tab, label) => `<button class="btn btn-gold btn-sm" data-action="tab" data-tab="${tab}">${esc(label)}</button>`;
/* CTA de estado vazio que abre o modal direto (sem passeio por outra aba). */
const ctaAction = (action, label, cls) => `<button class="btn ${cls || "btn-gold"} btn-sm" data-action="${action}">${esc(label)}</button>`;
/* Urgência relativa do retorno, a partir da data combinada (fuso SP). */
function relativeDue(iso) {
  if (!iso) return { label: "Sem data de retorno", cls: "badge-gray" };
  const dayMs = 86400000;
  const diff = Math.round((Date.parse(String(iso).slice(0, 10) + "T12:00:00Z") - Date.parse(todaySP() + "T12:00:00Z")) / dayMs);
  if (diff < 0) return { label: `Atrasado há ${plural(-diff, "dia", "dias")} · ${fmtDate(iso)}`, cls: "badge-bad" };
  if (diff === 0) return { label: `Hoje · ${fmtDate(iso)}`, cls: "badge-warn" };
  if (diff === 1) return { label: `Amanhã · ${fmtDate(iso)}`, cls: "badge-royal" };
  return { label: `Em ${plural(diff, "dia", "dias")} · ${fmtDate(iso)}`, cls: "badge-royal" };
}
function optionsHtml(map, selected, placeholder) {
  let h = placeholder ? `<option value="">${esc(placeholder)}</option>` : "";
  for (const [v, label] of Object.entries(map))
    h += `<option value="${esc(v)}" ${String(selected || "") === v ? "selected" : ""}>${esc(label)}</option>`;
  return h;
}
function sellerOptions(selected, placeholder, activeOnly) {
  let h = placeholder ? `<option value="">${esc(placeholder)}</option>` : "";
  for (const s of D().sellers) {
    /* Desligado não recebe lead/venda nova: fora das listas de
       atribuição (só aparece se já for o dono atual do registro).
       Nos filtros ele continua, p/ recapitulação do gestor. */
    if (activeOnly && s.active === false && s.id !== selected) continue;
    h += `<option value="${esc(s.id)}" ${s.id === selected ? "selected" : ""}>${esc(s.name)}${s.active === false ? " (desligado)" : ""}</option>`;
  }
  return h;
}
function admOptions(selected) {
  let h = `<option value="">Selecione a administradora</option>`;
  for (const a of D().administradoras) h += `<option value="${esc(a.id)}" ${a.id === selected ? "selected" : ""}>${esc(a.name)}</option>`;
  return h;
}

/* ============================================================
   DOCUMENTOS DO CLIENTE + ÁUDIO DA PRÉ-CHECAGEM
   Uma vaga por categoria, fixada no cliente. Os 4 primeiros são
   obrigatórios para finalizar; o comprovante de pagamento é
   obrigatório para o administrativo aprovar; o áudio nunca trava
   (alerta âmbar até fixar). Arquivo só abre com login e permissão.
   ============================================================ */
const DOC_CATEGORIES = [
  { key: "documento_pessoal", label: "Documento pessoal", required: true, hint: "RG/CNH do cliente (PDF ou foto)" },
  { key: "comprovante_residencia", label: "Comprovante de residência", required: true, hint: "Conta de luz/água ou similar (PDF ou foto)" },
  { key: "comprovante_renda", label: "Comprovante de renda", required: true, hint: "Holerite, extrato ou similar (PDF ou foto)" },
  { key: "contrato_proposta", label: "Contrato ou proposta assinada", required: true, hint: "Contrato/proposta assinado (PDF ou foto)" },
  { key: "comprovante_pagamento", label: "Comprovante de pagamento", required: false, hint: "Obrigatório para o administrativo aprovar" },
  { key: "pre_checagem", label: "Áudio da pré-checagem", required: false, audio: true, hint: "Envie o áudio do WhatsApp ou grave aqui. Não trava a venda: o alerta continua até fixar." }
];
const DOC_MAX_BYTES = 8 * 1024 * 1024;
const AUDIO_MAX_BYTES = 16 * 1024 * 1024;
const docsOfLead = (leadId) => { const m = dataIndex().docsByLead.get(leadId); return m ? [...m.values()] : []; };
const docOf = (leadId, key) => { const m = dataIndex().docsByLead.get(leadId); return (m && m.get(key)) || null; };
const missingRequiredDocs = (leadId) => DOC_CATEGORIES
  .filter((c) => c.required && !docOf(leadId, c.key));
function canUploadDocs(lead) {
  if (!lead) return false;
  return isGestor() || (!isAdmin() && S.user.sellerId && lead.sellerId === S.user.sellerId);
}
function fmtBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toLocaleString("pt-BR", { maximumFractionDigits: 0 }) + " KB";
  return (n / (1024 * 1024)).toLocaleString("pt-BR", { maximumFractionDigits: 1 }) + " MB";
}
async function uploadDocument(leadId, category, blob, fileName) {
  const generation = sessionGeneration;
  const path = "/api/leads/" + encodeURIComponent(leadId) + "/documents";
  let res;
  try {
    res = await fetch(path, {
      method: "POST",
      headers: {
        "Content-Type": blob.type || "application/octet-stream",
        "x-doc-category": category,
        "x-file-name": encodeURIComponent(fileName || "arquivo")
      },
      body: blob
    });
  } catch (e) {
    throw new Error("Não consegui enviar o arquivo agora. Confira sua conexão e tente de novo.");
  }
  let body = null;
  try { body = await res.json(); } catch (e) { /* resposta sem conteúdo legível */ }
  if (!res.ok) {
    const err = new Error((body && body.error) || "Não consegui enviar o arquivo agora. Confira sua conexão e tente de novo.");
    err.status = res.status; err.missing = (body && body.missing) || null;
    if (res.status === 401) err.sessionEnded = handleUnauthorized(path, generation);
    throw err;
  }
  return body;
}
function docsPanelInnerHtml(leadId, opts) {
  opts = opts || {};
  const lead = leadById(leadId);
  const canUpload = !opts.readOnly && canUploadDocs(lead);
  const missing = missingRequiredDocs(leadId);
  const audioDoc = docOf(leadId, "pre_checagem");
  return `
  <div class="docs-summary ${missing.length ? "docs-summary-warn" : "docs-summary-ok"}" role="status">
    ${missing.length
      ? `<strong>Documentação obrigatória: faltam ${fmtNum(missing.length)} de 4.</strong>
         <span>Para finalizar a venda, fixe: ${missing.map((c) => esc(c.label.toLowerCase())).join(", ")}.</span>`
      : `<strong>✓ Documentação obrigatória completa (4 de 4).</strong>
         <span>${docOf(leadId, "comprovante_pagamento")
           ? "Comprovante de pagamento fixado: pronto para o administrativo conferir."
           : "Falta o comprovante de pagamento para o administrativo aprovar."}</span>`}
    ${audioDoc ? "" : `<span class="docs-summary-audio">⚠ Áudio da pré-checagem pendente — não trava a venda, mas o alerta continua até fixar.</span>`}
  </div>
  <div class="docs-grid">
  ${DOC_CATEGORIES.map((cat) => {
    const doc = docOf(leadId, cat.key);
    const accept = cat.audio
      ? "audio/*,.opus,.ogg,.mp3,.m4a,.wav,.webm,.amr,.aac"
      : "application/pdf,image/jpeg,image/png,image/webp,image/heic,image/heif,.pdf,.jpg,.jpeg,.png,.webp,.heic";
    return `<div class="doc-card ${doc ? "doc-ok" : cat.audio ? "doc-pending" : "doc-missing"}">
      <div class="doc-card-head">
        <strong>${esc(cat.label)}${cat.required ? ' <span class="req" aria-hidden="true">*</span>' : ""}</strong>
        ${doc ? `<span class="badge badge-ok">✓ Fixado</span>`
          : cat.audio ? `<span class="badge badge-warn">⚠ Pendente</span>`
          : `<span class="badge badge-bad">Faltando</span>`}
      </div>
      <p class="doc-hint">${esc(cat.hint)}</p>
      ${doc ? `<p class="doc-meta" title="${esc(doc.fileName)}">${esc(doc.fileName)}<br>
        <span class="muted">${fmtBytes(doc.size)} · ${fmtDateTime(doc.uploadedAt)}${doc.uploadedByName ? " · " + esc(doc.uploadedByName) : ""}</span></p>
        ${cat.audio ? `<audio class="doc-audio" controls preload="metadata" src="${esc(safeUrl(doc.url))}"></audio>` : ""}`
        : `<p class="doc-meta muted">Nenhum arquivo fixado ainda.</p>`}
      <div class="doc-actions">
        ${doc ? `<a class="btn btn-royal btn-sm" href="${esc(safeUrl(doc.url))}" target="_blank" rel="noopener">Abrir</a>` : ""}
        ${canUpload ? `<button type="button" class="btn ${doc ? "btn-ghost" : "btn-gold"} btn-sm doc-upload-label" data-doc-upload-btn="${esc(cat.key)}">${doc ? "Substituir" : cat.audio ? "Enviar áudio" : "Enviar arquivo"}</button>
          <input type="file" class="doc-file-input" data-doc-upload="${esc(cat.key)}" accept="${accept}" hidden aria-label="${esc(cat.label)}: escolher arquivo">` : ""}
        ${canUpload && cat.audio ? `<button type="button" class="btn btn-ghost btn-sm" data-doc-record>● Gravar áudio</button>` : ""}
        ${doc && isGestor() && !opts.readOnly
          ? `<button type="button" class="btn btn-danger btn-sm" data-doc-delete="${esc(doc.id)}" data-doc-label="${esc(cat.label)}">Excluir</button>` : ""}
      </div>
      ${cat.audio && canUpload ? `<p class="doc-record-status small muted" data-doc-record-status hidden></p>` : ""}
    </div>`;
  }).join("")}
  </div>
  ${isAdmin() && !opts.readOnly
    ? `<p class="small muted" style="margin:10px 0 0">Você está em leitura de conferência: abra os documentos e ouça a pré-checagem. Quem envia/substitui é o vendedor ou o gestor; excluir é só o gestor.</p>` : ""}`;
}
function docsPanelHtml(leadId, opts) {
  if (!leadId) {
    return `<div class="docs-panel" data-docs-panel=""><p class="form-note">Selecione o cliente primeiro: os documentos ficam fixados no cadastro dele e a trava de finalização confere a documentação obrigatória.</p></div>`;
  }
  return `<div class="docs-panel" data-docs-panel="${esc(leadId)}">${docsPanelInnerHtml(leadId, opts)}</div>`;
}
/* Operações de documentos em andamento, por cliente: upload de
   arquivo, envio da gravação, gravação ativa e pedido de microfone
   pendente. Enquanto houver alguma, o fechamento trava a troca de
   cliente e nenhum redesenho assíncrono toca o painel de outro
   cliente (documento nunca vai para o cadastro errado). */
const docOpsByLead = new Map();
function docOpsEntry(leadId) {
  const key = String(leadId || "");
  let entry = docOpsByLead.get(key);
  if (!entry) {
    entry = { upload: 0, recordingUpload: 0, recording: 0, requestingMic: 0 };
    docOpsByLead.set(key, entry);
  }
  return entry;
}
function docOpStart(leadId, kind) {
  docOpsEntry(leadId)[kind]++;
  syncSaleLeadLock();
}
function docOpEnd(leadId, kind) {
  const key = String(leadId || "");
  const entry = docOpsByLead.get(key);
  if (entry) {
    entry[kind] = Math.max(0, entry[kind] - 1);
    if (!entry.upload && !entry.recordingUpload && !entry.recording && !entry.requestingMic)
      docOpsByLead.delete(key);
  }
  syncSaleLeadLock();
}
function docOpsBusy(leadId) {
  const busy = (e) => !!(e && (e.upload || e.recordingUpload || e.recording || e.requestingMic));
  if (leadId != null) return busy(docOpsByLead.get(String(leadId)));
  for (const entry of docOpsByLead.values()) if (busy(entry)) return true;
  return false;
}
/* Trava do seletor de cliente no fechamento (saleFormModal): com
   upload/gravação/pedido de microfone em andamento, o select fica
   desabilitado e o aviso aparece. Sem formulário de venda na tela,
   não faz nada. */
function syncSaleLeadLock() {
  const sel = $("#vf-lead");
  if (!sel) return;
  const busy = docOpsBusy();
  sel.disabled = busy;
  if (busy) sel.setAttribute("aria-describedby", "vf-lead-lock");
  else sel.removeAttribute("aria-describedby");
  const note = $("#vf-lead-lock");
  if (note) note.hidden = !busy;
}
/* Gravador da pré-checagem ativo (um por vez): fechar/trocar o modal
   ou trocar o painel para a gravação, libera o microfone e o
   relógio, e cancela o envio — nada de microfone aberto nem upload
   fantasma depois de fechar. */
let stopActiveDocRecorder = null;
let activeDocRecorder = null; /* { leadId, panel, recordBtn, cancel } */
function cancelActiveDocRecorder() {
  if (activeDocRecorder) activeDocRecorder.cancel();
  else if (stopActiveDocRecorder) stopActiveDocRecorder();
}
function wireDocsPanel(root, leadId, opts) {
  opts = opts || {};
  const panel = $("[data-docs-panel]", root);
  /* Trocar o painel por qualquer motivo (outro cliente, "sem
     cliente", leitura, modal fechado) cancela a gravação e o pedido
     de microfone do painel anterior: microfone nunca fica aberto
     sem o botão dele na tela. */
  if (activeDocRecorder && (!panel || !leadId
      || activeDocRecorder.panel !== panel
      || String(activeDocRecorder.leadId) !== String(leadId)
      || (activeDocRecorder.recordBtn && !activeDocRecorder.recordBtn.isConnected)))
    cancelActiveDocRecorder();
  if (!panel || !leadId) return;
  /* Painel de outro cliente: nunca religar os botões dele com os
     dados/handlers do cliente anterior. */
  if (panel.dataset.docsPanel !== String(leadId)) return;
  const panelStillCurrent = () => {
    const fresh = $("[data-docs-panel]", root);
    return !!(fresh && fresh.isConnected && fresh.dataset.docsPanel === String(leadId));
  };
  const rerender = async (category, action) => {
    await loadState();
    if (!S.user) return; /* sessão encerrou durante o envio */
    renderApp(); /* badges e alerta âmbar atrás do modal acompanham */
    /* Se o cliente trocou (ou o modal fechou/trocou) enquanto o
       envio terminava, o painel novo é de outro cliente: não
       preencher nem religar nada nele. */
    if (!panelStillCurrent()) return;
    const fresh = $("[data-docs-panel]", root);
    fresh.innerHTML = docsPanelInnerHtml(leadId, opts);
    wireDocsPanel(root, leadId, opts);
    /* Quem hospeda o painel (conferência) atualiza checklist/ajudas
       sabendo QUAL documento mexeu. */
    if (opts.onChange) opts.onChange(category, action);
  };
  $$("[data-doc-upload-btn]", panel).forEach((btn) => {
    btn.addEventListener("click", () => {
      const input = panel.querySelector(`[data-doc-upload="${btn.dataset.docUploadBtn}"]`);
      if (input) input.click();
    });
  });
  $$("[data-doc-upload]", panel).forEach((input) => {
    input.addEventListener("change", async () => {
      const file = input.files && input.files[0];
      input.value = "";
      if (!file) return;
      const category = input.dataset.docUpload;
      const cat = DOC_CATEGORIES.find((c) => c.key === category);
      const limit = cat && cat.audio ? AUDIO_MAX_BYTES : DOC_MAX_BYTES;
      if (file.size > limit) {
        toast(cat && cat.audio
          ? "Áudio muito grande. O limite é 16 MB por áudio de pré-checagem."
          : "Arquivo muito grande. O limite é 8 MB por documento (PDF ou foto).", true);
        return;
      }
      const label = panel.querySelector(`[data-doc-upload-btn="${category}"]`);
      if (label) { label.classList.add("doc-uploading"); label.disabled = true; label.textContent = "Enviando…"; }
      docOpStart(leadId, "upload");
      try {
        const result = await uploadDocument(leadId, category, file, file.name);
        toast(result.reopenedReview
          ? (cat ? cat.label : "Documento") + " substituído. A venda aprovada voltou para conferência do administrativo."
          : (cat ? cat.label : "Documento") + " fixado no cliente. ✓");
        await rerender(category, "upload");
      } catch (e) {
        if (e && e.sessionEnded) return;
        toast(userErrorMessage(e), true);
        /* Só restaura o rótulo se ele ainda é o painel deste cliente. */
        if (label && label.isConnected && panelStillCurrent()) {
          label.classList.remove("doc-uploading"); label.disabled = false;
          label.textContent = docOf(leadId, category)
            ? "Substituir" : cat && cat.audio ? "Enviar áudio" : "Enviar arquivo";
        }
      } finally {
        docOpEnd(leadId, "upload");
      }
    });
  });
  $$("[data-doc-delete]", panel).forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (btn.dataset.confirming !== "1") {
        btn.dataset.confirming = "1";
        btn.textContent = "Confirmar exclusão?";
        btn.classList.add("btn-danger-solid");
        setTimeout(() => {
          if (btn.isConnected && btn.dataset.confirming === "1") {
            btn.dataset.confirming = ""; btn.textContent = "Excluir";
            btn.classList.remove("btn-danger-solid");
          }
        }, 5000);
        return;
      }
      btn.disabled = true; btn.textContent = "Excluindo…";
      const deletedCategory = (docsOfLead(leadId)
        .find((doc) => String(doc.id) === String(btn.dataset.docDelete)) || {}).category || null;
      try {
        await del("/api/documents/" + encodeURIComponent(btn.dataset.docDelete));
        toast((btn.dataset.docLabel || "Documento") + " excluído.");
        await rerender(deletedCategory, "delete");
      } catch (e) {
        if (e && e.sessionEnded) return;
        toast(userErrorMessage(e), true);
        if (btn.isConnected && panelStillCurrent()) {
          btn.disabled = false; btn.dataset.confirming = ""; btn.textContent = "Excluir";
          btn.classList.remove("btn-danger-solid");
        }
      }
    });
  });
  const recordBtn = $("[data-doc-record]", panel);
  if (recordBtn) {
    /* Painel novo/redesenhado substitui o anterior: encerra qualquer
       gravação ou pedido de microfone velho antes de religar. */
    if (activeDocRecorder) cancelActiveDocRecorder();
    let recorder = null, stream = null, chunks = [], timer = null, startedAt = 0;
    let cancelled = false, requestingMic = false;
    let micOpActive = false, recordingOpActive = false;
    const status = $("[data-doc-record-status]", panel);
    const stopTracks = () => { if (stream) stream.getTracks().forEach((t) => t.stop()); stream = null; };
    const clearTimer = () => { if (timer) { clearInterval(timer); timer = null; } };
    const endMicOp = () => { if (micOpActive) { micOpActive = false; docOpEnd(leadId, "requestingMic"); } };
    const endRecordingOp = () => { if (recordingOpActive) { recordingOpActive = false; docOpEnd(leadId, "recording"); } };
    /* Fechar o modal (ou trocar de painel/cliente) chama isto: cancela
       sem enviar, para o relógio e libera o microfone na hora. Se o
       getUserMedia ainda estiver pendente, o cancelled faz o stream
       ser liberado assim que ele chegar, sem começar a gravar — e a
       trava de troca de cliente só solta quando o pedido resolve. */
    const cancelRecording = () => {
      cancelled = true;
      clearTimer();
      if (recorder && recorder.state === "recording") {
        try { recorder.stop(); } catch (e) { endRecordingOp(); }
      } else {
        endRecordingOp();
      }
      stopTracks();
      chunks = [];
      if (activeDocRecorder && activeDocRecorder.cancel === cancelRecording)
        activeDocRecorder = null;
      if (stopActiveDocRecorder === cancelRecording) stopActiveDocRecorder = null;
    };
    activeDocRecorder = { leadId, panel, recordBtn, cancel: cancelRecording };
    stopActiveDocRecorder = cancelRecording;
    recordBtn.addEventListener("click", async () => {
      if (recorder && recorder.state === "recording") { recorder.stop(); return; }
      if (requestingMic) return; /* permissão do microfone já pedida */
      if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia
        || typeof MediaRecorder === "undefined") {
        toast("Este navegador não permite gravar aqui. Envie o áudio da pré-checagem vindo do WhatsApp pelo botão Enviar áudio.", true);
        return;
      }
      requestingMic = true;
      micOpActive = true;
      docOpStart(leadId, "requestingMic");
      let micStream = null;
      try {
        micStream = await navigator.mediaDevices.getUserMedia({ audio: true });
      } catch (e) {
        requestingMic = false;
        endMicOp();
        if (!cancelled && recordBtn.isConnected && panelStillCurrent())
          toast("Microfone não liberado. Permita o microfone no navegador ou envie o áudio do WhatsApp.", true);
        return;
      }
      requestingMic = false;
      endMicOp();
      if (cancelled || !recordBtn.isConnected || !panelStillCurrent()) {
        /* Modal fechou/trocou enquanto o navegador pedia o microfone:
           libera o stream e não grava nem envia nada. */
        micStream.getTracks().forEach((t) => t.stop());
        return;
      }
      stream = micStream;
      chunks = [];
      const rec = new MediaRecorder(stream);
      recorder = rec;
      rec.addEventListener("dataavailable", (ev) => { if (ev.data && ev.data.size) chunks.push(ev.data); });
      rec.addEventListener("stop", async () => {
        clearTimer(); stopTracks(); endRecordingOp();
        if (cancelled || !recordBtn.isConnected) { chunks = []; return; } /* sem upload fantasma */
        docOpStart(leadId, "recordingUpload");
        try {
          if (panelStillCurrent()) {
            recordBtn.disabled = true; recordBtn.textContent = "Enviando gravação…";
            if (status && status.isConnected) {
              status.hidden = false;
              status.textContent = "Gravação encerrada. Fixando o áudio no cliente…";
            }
          }
          const type = rec.mimeType || "audio/webm";
          const ext = type.includes("mp4") ? "m4a" : type.includes("ogg") ? "ogg" : "webm";
          const blob = new Blob(chunks, { type });
          chunks = [];
          if (!blob.size) throw new Error("A gravação ficou vazia. Grave novamente.");
          await uploadDocument(leadId, "pre_checagem", blob, "pre-checagem-gravada." + ext);
          toast("Áudio da pré-checagem gravado e fixado. Alerta encerrado. ✓");
          await rerender("pre_checagem", "record");
        } catch (e) {
          if (e && e.sessionEnded) return;
          toast(userErrorMessage(e), true);
          if (recordBtn.isConnected && panelStillCurrent()) {
            recordBtn.disabled = false; recordBtn.textContent = "● Gravar áudio";
            recordBtn.classList.remove("doc-recording");
          }
          if (status && status.isConnected && panelStillCurrent()) status.hidden = true;
        } finally {
          docOpEnd(leadId, "recordingUpload");
        }
      });
      rec.start();
      recordingOpActive = true;
      docOpStart(leadId, "recording");
      startedAt = Date.now();
      recordBtn.textContent = "■ Parar e enviar (0:00)";
      recordBtn.classList.add("doc-recording");
      if (status) {
        status.hidden = false;
        status.textContent = "Gravando a pré-checagem… fale com o cliente e toque em Parar e enviar ao terminar.";
      }
      timer = setInterval(() => {
        if (cancelled || !recordBtn.isConnected) { cancelRecording(); return; }
        const secs = Math.floor((Date.now() - startedAt) / 1000);
        recordBtn.textContent = "■ Parar e enviar (" + Math.floor(secs / 60) + ":"
          + String(secs % 60).padStart(2, "0") + ")";
        if (secs >= 600 && recorder && recorder.state === "recording") recorder.stop();
      }, 500);
    });
  }
}
function documentsModal(leadId) {
  const lead = leadById(leadId);
  if (!lead) { toast("Cliente não encontrado.", true); return; }
  const root = openModal("Documentos do cliente",
    lead.name + " — documentação fixada no cadastro, com trava de finalização e áudio da pré-checagem.",
    docsPanelHtml(leadId)
    + `<div class="modal-actions"><button type="button" class="btn btn-gold" data-docs-close>Fechar</button></div>`,
    { wide: true });
  wireDocsPanel(root, leadId);
  $("[data-docs-close]", root).addEventListener("click", requestCloseModal);
  refreshModalSnapshot();
}

/* ============================================================
   Inicialização: setup do primeiro gestor, login ou CRM
   ============================================================ */
/* Endereço direto da TV da empresa (2026-12-19): abrir /tv entra
   direto no Modo TV aprovado (Dashboard do Ciclo, Top 3 e Corrida
   da Meta girando), sem navegar pelo menu. Já logado, entra na
   abertura; sem sessão, o login normal aparece primeiro e, ao
   entrar, cai direto na TV. Esc/botão Sair saem da TV p/ o CRM
   normal (a URL continua /tv: recarregar volta p/ a TV, prático
   no aparelho da sala). Qualquer papel logado já tinha o botão
   Modo TV e a aba Gamificação, com dados filtrados pelo servidor
   p/ o papel — /tv não expõe nada além disso. */
const TV_DIRECT = window.location.pathname === "/tv"
  || window.location.pathname === "/tv/";
function maybeEnterTvDirect() {
  if (!TV_DIRECT || !S.user || !S.data || tvMode) return;
  enterTvMode().catch(() => { /* sem tela cheia/dado: fica no CRM */ });
}
/* PWA: registra o service worker (instalar na tela inicial + cache
   só de estático versionado). Só https ou localhost, depois do
   load p/ não disputar com a abertura, e falha em silêncio — sem
   SW o CRM funciona igual. Sem recarregar a página sozinho em
   atualização: a próxima abertura já vem na versão nova. */
function registerServiceWorker() {
  try {
    if (!("serviceWorker" in navigator)) return;
    const host = window.location.hostname;
    const local = host === "localhost" || host === "127.0.0.1" || host === "[::1]";
    if (window.location.protocol !== "https:" && !local) return;
    const register = () => {
      navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(() => {});
    };
    if (document.readyState === "complete") register();
    else window.addEventListener("load", register, { once: true });
  } catch (e) { /* navegador sem SW: segue sem */ }
}
async function boot() {
  try {
    const b = await api("/api/bootstrap");
    if (b.companyName) S.companyName = b.companyName;
    if (b.needsSetup) return renderAuth(true, b.setupTokenRequired);
    if (!b.user) return renderAuth(false);
    beginLocalSession(b.user);
    await loadState();
    renderApp();
    connectLive();
    maybeEnterTvDirect();
  } catch (e) {
    if (e && e.sessionEnded) return; /* 401 já voltou p/ o login */
    $("#app").innerHTML = `<div class="wrap auth-wrap"><div class="auth-shell">${bannerHtml(null)}
      <div class="auth-card"><h2>Não foi possível carregar</h2>
      <div class="error-box" role="alert">${esc(userErrorMessage(e))}</div>
      <p class="hint" style="margin-top:14px">Confira sua conexão e tente novamente.</p>
      <button class="btn btn-gold" data-action="reload-page">Tentar de novo</button></div></div></div>`;
    bindScreen();
  }
}
let loadStateSeq = 0;
async function loadState() {
  const seq = ++loadStateSeq;
  const generation = sessionGeneration;
  const userId = S.user ? S.user.id : null;
  const data = await api("/api/state?month=" + encodeURIComponent(S.month));
  if (seq !== loadStateSeq) return; /* resposta velha: descarta */
  /* Logout/login de outra pessoa durante a chamada: a resposta da
     sessão velha não repovoa a sessão seguinte. */
  if (generation !== sessionGeneration) return;
  if (userId && (!S.user || S.user.id !== userId)) return;
  S.data = data;
  if (S.data.user) S.user = S.data.user;
  for (const n of S.data.rankNotifications || []) {
    if (n.readAt || seenRankNotifications.has(n.id)) continue;
    seenRankNotifications.add(n.id);
    if (rankNotificationsSeeded && S.user && n.sellerId === S.user.sellerId) {
      toast(n.message);
    }
  }
  rankNotificationsSeeded = true;
  /* Cursor da comemoração ao vivo: só festa depois daqui (atualizar a
     página não repete festa antiga). */
  if (S.data.live && Number.isInteger(S.data.live.celebrationSeq)) {
    liveSeq = liveSeq == null
      ? S.data.live.celebrationSeq
      : Math.max(liveSeq, S.data.live.celebrationSeq);
  }
}
async function refresh(keepTab) {
  await loadState();
  /* Estado novo pode mudar venda/comissão: borderô/folha em cache
     caducam e são buscados de novo (pré-carga em idle reaquece). */
  invalidateBordero();
  S.premKey = ""; /* premiação recarrega ao abrir a aba, com dado novo */
  renderApp();
  if (!keepTab) window.scrollTo({ top: 0, behavior: "smooth" });
}

/* ---------- Banner (login) e barra compacta (CRM logado) ----------
   No CRM logado a logo grande do topo saiu (decisão do Flavio,
   2026-12-15): na tela já ficam a logo do menu lateral e a do card
   do dashboard, então a faixa/herói acima do "Olá" só repetia a
   marca e roubava espaço dos números. Fica uma barra compacta só
   com os controles (tema, som, usuário). O login/primeiro acesso
   mantém o banner completo com logo e slogan. */
function bannerHtml(user) {
  applyTheme();
  const dark = isDarkTheme();
  const soundOn = celebrationSoundOn();
  const topbar = `<div class="banner-topbar">
      <div class="banner-chips">
        <button type="button" class="banner-chip" data-action="toggle-theme" aria-pressed="${dark}" title="Alternar entre modo claro e modo escuro">${dark ? "Modo claro" : "Modo escuro"} ${dark ? SUN_ICON : MOON_ICON}</button>
        ${user ? `<span class="banner-top-div" aria-hidden="true"></span>
        <button type="button" class="banner-chip" data-action="toggle-sound" aria-pressed="${soundOn}" title="Som de aplausos, fogos e motor da Corrida da Meta ao fechar venda, bater meta ou ultrapassar">${soundOn ? "Som ligado" : "Som desligado"} ${soundOn ? SOUND_ON_ICON : SOUND_OFF_ICON}</button>` : ""}
        <span class="banner-top-div" aria-hidden="true"></span>
        ${user ? `<div class="banner-user"><span>${esc(user.name)}</span>${avatarHtml({ name: user.name, photo: userPhoto(user) })}</div>`
        : `<span class="banner-chip banner-chip-static">Sem login ${PERSON_ICON}</span>`}
      </div>
    </div>`;
  if (user) return `<header class="banner banner-compact">${topbar}</header>`;
  return `<header class="banner banner-auth">${bannerArtHtml()}
    ${topbar}
    <div class="banner-inner">
      <div class="logo-lockup">
        ${brandLogoHtml("brand-logo-img")}
      </div>
      <div class="banner-right">
        <div class="slogan"><span class="slogan-white">Realizando sonhos,</span><span class="script">conquistando você!</span><span class="slogan-rule" aria-hidden="true"></span></div>
      </div>
    </div>
  </header>`;
}
/* ---------- Telas de acesso: setup e login ---------- */
function renderAuth(isSetup, setupTokenRequired) {
  shellSignature = null;
  /* Sair/expirar limpa rascunhos em memória (grade e conferência):
     nada digitado por um usuário aparece para o próximo. */
  commissionDrafts.clear();
  reviewDrafts.clear();
  pubDrafts.clear(); pubPauseDrafts.clear(); repasseDrafts.clear();
  S.borderoOverride = "";
  /* Primeiro acesso é sem token por padrão (decisão do Flavio,
     2026-12-13); o campo só aparece quando o servidor avisa que a
     trava opcional CRM_SETUP_TOKEN está ligada. */
  const showSetupToken = isSetup && setupTokenRequired === true;
  $("#app").innerHTML = `<div class="wrap auth-wrap"><div class="auth-shell${isSetup ? " auth-setup" : ""}">
    ${bannerHtml(null)}
    <main class="auth-card">
      <h2>${isSetup ? 'Primeiro acesso ao <span class="auth-title-crm">CRM</span>' : 'Entrar no <span class="auth-title-crm">CRM</span>'}</h2>
      <p class="hint">${isSetup
        ? "Crie a conta do gestor dono da empresa. Depois, dentro do CRM, você cadastra os vendedores, o administrativo e o restante da equipe."
        : "Gestores, administrativo e vendedores entram com e-mail e senha próprios. Se ainda não tem acesso, peça ao gestor."}</p>
      <form id="auth-form" novalidate>
        <p class="required-legend small muted" style="margin:0 0 12px"><span class="req" aria-hidden="true">*</span> Campo obrigatório</p>
        ${showSetupToken ? `<div class="field field-token"><label for="auth-setup-token">Token de primeiro acesso <span class="req" aria-hidden="true">*</span><span class="sr-only" style="position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap"> (obrigatório)</span></label>
          <input id="auth-setup-token" name="setupToken" type="password" autocomplete="off" required placeholder="Cole o token de primeiro acesso">
          <span class="help">Este token protege a criação da conta do gestor: ele vem da variável <strong>CRM_SETUP_TOKEN</strong> configurada no servidor. Sem o token, ninguém cria a primeira conta.</span></div>` : ""}
        ${isSetup ? `<div class="field"><label for="auth-name">Seu nome completo <span class="req" aria-hidden="true">*</span><span class="sr-only" style="position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap"> (obrigatório)</span></label>
          <input id="auth-name" name="name" autocomplete="name" required placeholder="Ex.: Flávio Souza"></div>` : ""}
        <div class="field"><label for="auth-email">E-mail <span class="req" aria-hidden="true">*</span><span class="sr-only" style="position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap"> (obrigatório)</span></label>
          <input id="auth-email" name="email" type="email" autocomplete="email" required placeholder="voce@empresa.com"></div>
        <div class="field field-pass"><label for="auth-pass">Senha <span class="req" aria-hidden="true">*</span><span class="sr-only" style="position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap"> (obrigatório)</span></label>
          <div style="display:flex;gap:8px;align-items:stretch">
            <input id="auth-pass" name="password" type="password" autocomplete="${isSetup ? "new-password" : "current-password"}" required ${isSetup ? 'minlength="12"' : ""} placeholder="${isSetup ? "Crie sua senha" : "Sua senha"}" style="flex:1;min-width:0">
            <button type="button" class="btn btn-ghost btn-sm" id="auth-pass-toggle" aria-pressed="false" aria-label="Mostrar senha">Mostrar</button>
          </div>
          ${isSetup ? `<span class="help">Mínimo de 12 caracteres. Use uma frase-senha fácil de lembrar e difícil de adivinhar (ex.: três ou quatro palavras juntas). Senhas comuns são recusadas. Guarde bem: é a senha do dono do CRM.</span>` : `<span class="help">Esqueceu a senha? Peça ao gestor para redefinir o seu acesso.</span>`}</div>
        <div id="auth-error"></div>
        <button class="btn btn-gold" type="submit" id="auth-submit" style="padding:14px;font-size:16px">
          ${isSetup ? "Criar conta do gestor e entrar" : "Entrar"}</button>
      </form>
      ${isSetup ? `<div class="auth-note">O CRM começa vazio, sem dados inventados: só a meta da empresa e a administradora Promove Consórcio já vêm cadastradas — tudo editável depois na aba Equipe.</div>` : ""}
    </main>
    <footer class="footer"><strong>SS Capital Prime</strong> • Juntos por grandes conquistas!</footer>
  </div></div>`;
  const passToggle = $("#auth-pass-toggle");
  if (passToggle) passToggle.addEventListener("click", () => {
    const pass = $("#auth-pass");
    const show = pass.type === "password";
    pass.type = show ? "text" : "password";
    passToggle.textContent = show ? "Ocultar" : "Mostrar";
    passToggle.setAttribute("aria-pressed", String(show));
    passToggle.setAttribute("aria-label", show ? "Ocultar senha" : "Mostrar senha");
    pass.focus({ preventScroll: true });
  });
  $("#auth-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (showSetupToken && !$("#auth-setup-token").value.trim()) {
      $("#auth-error").innerHTML = `<div class="error-box" role="alert">Informe o token de primeiro acesso (variável CRM_SETUP_TOKEN do servidor) para criar a conta do gestor.</div>`;
      $("#auth-setup-token").focus();
      return;
    }
    if (isSetup && $("#auth-pass").value.length < 12) {
      $("#auth-error").innerHTML = `<div class="error-box" role="alert">A senha precisa ter no mínimo 12 caracteres. Use uma frase-senha fácil de lembrar e difícil de adivinhar.</div>`;
      $("#auth-pass").focus();
      return;
    }
    const btn = $("#auth-submit"), btnLabel = btn.innerHTML;
    btn.disabled = true; btn.setAttribute("aria-busy", "true");
    btn.textContent = isSetup ? "Criando sua conta…" : "Entrando…";
    $("#auth-error").innerHTML = "";
    const payload = { email: $("#auth-email").value.trim(), password: $("#auth-pass").value };
    if (isSetup) payload.name = $("#auth-name").value.trim();
    if (showSetupToken) payload.setupToken = $("#auth-setup-token").value.trim();
    try {
      const r = await post(isSetup ? "/api/setup" : "/api/login", payload);
      beginLocalSession(r.user);
      await loadState();
      renderApp();
      connectLive();
      maybeEnterTvDirect();
      toast(isSetup ? "Conta do gestor criada. Bem-vindo, " + S.user.name.split(" ")[0] + "!" : "Bem-vindo de volta, " + S.user.name.split(" ")[0] + "!");
    } catch (e) {
      $("#auth-error").innerHTML = `<div class="error-box" role="alert">${esc(userErrorMessage(e))}</div>`;
      btn.disabled = false; btn.removeAttribute("aria-busy"); btn.innerHTML = btnLabel;
    }
  });
  bindScreen();
  const first = $("#auth-name") || $("#auth-email");
  if (first) first.focus();
}

/* ============================================================
   Estrutura principal do CRM (banner, sessão, título, abas)
   ============================================================ */
function renderApp() {
  const d = D(), u = S.user;
  const pendingPre = (d.dashboard && d.dashboard.preCheckPending) || [];
  if ((S.tab === "bordero" || S.tab === "comissoes" || S.tab === "premiacao") && !isGestor()) S.tab = "painel";
  if (!TABS.some(([id]) => id === S.tab)) S.tab = "painel"; /* aba antiga (ex.: Dia a dia) cai no Painel */
  syncRoulettePresence(); /* gestor na Premiação segura a TV na roleta */
  const visibleTabs = TABS.filter(([id]) =>
    (id !== "bordero" && id !== "comissoes" && id !== "premiacao") || isGestor());
  if (u.role === "administrativo") {
    const ti = visibleTabs.findIndex(([id]) => id === "treinamentos");
    if (ti >= 0) visibleTabs.splice(ti, 1);
    if (S.tab === "treinamentos") S.tab = "painel";
  }
  const tabLabel = (visibleTabs.find((t) => t[0] === S.tab) || TABS[0])[1];
  /* Menu lateral no notebook (recolhível, preferência do aparelho);
     no celular a mesma navegação vira a barra fixa embaixo. */
  const sidebarCollapsed = prefGet("ss-sidebar") === "collapsed";
  const photo = userPhoto(u) || "";
  const signature = [u.id, u.name, u.email, u.role, photo.length, photo.slice(-32),
    sidebarCollapsed, pendingPre.length, isGestor()].join("|");
  const screenEl = $("#screen");
  if (screenEl && shellSignature === signature) {
    /* Caminho rápido (troca de aba/filtro): banner, menu lateral e
       faixa de sessão ficam intactos; só título, aba ativa e o miolo
       mudam. Visual idêntico, sem repintar a estrutura inteira. */
    $$(".tab[data-tab]").forEach((btn) => {
      const active = btn.dataset.tab === S.tab;
      btn.classList.toggle("active", active);
      if (active) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    });
    const titleEl = $(".screen-title"), subEl = $(".screen-sub"), monthEl = $(".month-label");
    if (titleEl) titleEl.textContent = tabLabel;
    if (subEl) subEl.textContent = TAB_SUB[S.tab] || "";
    if (monthEl) monthEl.textContent = monthLabel(S.month);
    screenEl.innerHTML = renderScreen();
    bindScreen();
    syncRouletteDom();
    if (tvMode) renderTvSlide();
    if (S.tab !== "bordero") scheduleBorderoPrefetch();
    const activeTabFast = $(".tab.active");
    if (activeTabFast && window.innerWidth <= 760) activeTabFast.scrollIntoView({ inline: "center", block: "nearest" });
    return;
  }
  shellSignature = signature;
  $("#app").innerHTML = `<div class="wrap app-wrap${sidebarCollapsed ? " sidebar-collapsed" : ""}">
    <aside class="sidebar" aria-label="Menu do CRM">
      <div class="sidebar-brand">
        ${brandLogoHtml("sidebar-ss")}
        <button type="button" class="sidebar-toggle" data-action="toggle-sidebar"
          aria-expanded="${!sidebarCollapsed}" aria-label="${sidebarCollapsed ? "Expandir menu lateral" : "Recolher menu lateral"}"
          title="${sidebarCollapsed ? "Expandir menu" : "Recolher menu"}">${sidebarCollapsed ? "›" : "‹"}</button>
      </div>
      <nav class="tabs${isGestor() ? " tabs-gestor" : ""}" aria-label="Abas do CRM">
        ${visibleTabs.map(([id, label]) => `<button class="tab ${S.tab === id ? "active" : ""}" data-action="tab" data-tab="${id}"${S.tab === id ? ' aria-current="page"' : ""} title="${esc(label)}">${icon(id)}<span>${esc(label)}</span></button>`).join("")}
      </nav>
      <div class="sidebar-foot"><strong>SS Capital Prime</strong><span>Juntos por grandes conquistas!</span></div>
    </aside>
    <div class="app-main">
    ${bannerHtml(u)}
    <section class="session" aria-label="Sessão">
      <div class="session-photo">${avatarHtml({ name: u.name, photo: userPhoto(u) }, "session-avatar")}</div>
      <div class="session-main">
        <strong>Olá, ${esc(u.name)} <span class="muted">·</span> ${esc(ROLES[u.role] || u.role)}</strong>
        <small>${esc(u.email)} · ${esc(companyName())}</small>
      </div>
      <div class="session-actions">
        <button class="btn btn-ghost btn-sm" data-action="change-my-photo">${userPhoto(u) ? "Trocar foto" : "Adicionar foto"}</button>
        ${userPhoto(u) ? `<button class="btn btn-ghost btn-sm" data-action="remove-my-photo">Remover foto</button>` : ""}
        <button class="btn btn-ghost btn-sm" data-action="enter-tv" title="Tela cheia para a TV da sala: dashboard, Top 3, Corrida da Meta, Ranking de Publicações e Roleta ao vivo alternando sozinhos">📺 Modo TV</button>
        <button class="btn btn-ghost btn-sm" data-action="change-password">Minha senha</button>
        <button class="btn btn-gold btn-sm" data-action="logout">Sair</button>
        <input id="my-photo-input" type="file" accept="image/jpeg,image/png,image/webp" hidden aria-label="Escolher sua foto">
      </div>
    </section>
    <div class="screen-head">
      <h1 class="screen-title">${esc(tabLabel)}</h1>
      <div class="month-picker" role="group" aria-label="Mês de referência">
        <button data-action="month-prev" aria-label="Mês anterior">‹</button>
        <span class="month-label">${esc(monthLabel(S.month))}</span>
        <button data-action="month-next" aria-label="Próximo mês">›</button>
      </div>
      <p class="screen-sub">${esc(TAB_SUB[S.tab] || "")}</p>
    </div>
    ${pendingPre.length ? `<div class="alert-amber" role="alert">${icon("alerta")}
      <div><strong>Pré-checagem pendente em ${plural(pendingPre.length, "venda", "vendas")}</strong>
      <p>A venda pode ser aprovada sem o áudio da pré-checagem, mas este alerta continua até ele ser fixado — a pré-checagem costuma ser feita de 2 a 4 dias após o contrato assinado.</p>
      <button class="btn btn-gold btn-sm" style="margin-top:10px" data-action="tab" data-tab="vendas">Ver vendas com pré-checagem pendente</button></div></div>` : ""}
    <main id="screen">${renderScreen()}</main>
    <footer class="footer">
      <strong>SS Capital Prime</strong> • Juntos por grandes conquistas!<br>
      <button class="btn btn-ghost btn-sm" data-action="top">↑ Voltar ao topo</button>
    </footer>
    </div>
  </div>`;
  bindScreen();
  syncRouletteDom();
  if (tvMode) renderTvSlide(); /* dados novos (festa ao vivo) refletem na TV */
  preloadCelebrationSounds(); /* logado: deixa aplausos/fogos prontos p/ comemorar */
  if (S.tab !== "bordero") scheduleBorderoPrefetch();
  const activeTab = $(".tab.active");
  if (activeTab && window.innerWidth <= 760) activeTab.scrollIntoView({ inline: "center", block: "nearest" });
}
function renderScreen() {
  switch (S.tab) {
    case "gamificacao": return viewGamificacao();
    case "graficos": return viewGraficos();
    case "leads": return viewLeads();
    case "retornos": return viewRetornos();
    case "levantamento": return viewLevantamento();
    case "vendas": return viewVendas();
    case "administrativo": return viewAdministrativo();
    case "publicacoes": return viewPublicacoes();
    case "premiacao": return isGestor() ? viewPremiacao() : viewPainel();
    case "comissoes": return isGestor() ? viewComissoes() : viewPainel();
    case "bordero": return isGestor() ? viewBordero() : viewPainel();
    case "equipe": return viewEquipe();
    case "treinamentos": return viewTreinamentos();
    default: return viewPainel();
  }
}
const pct = (v) => Math.max(0, Math.min(100, Number(v) || 0));
const PCT_FMT = new Intl.NumberFormat("pt-BR", { maximumFractionDigits: 1 });
const fmtPct = (v) => PCT_FMT.format(Number(v) || 0) + "%";

/* ============================================================
   DASHBOARD CINEMATOGRÁFICO + CORRIDA DA META
   Identidade SS Capital Prime: azul-marinho, preto e dourado.
   Só reais e cotas, na identidade SS Capital Prime.
   Posição na corrida = % da meta individual/da equipe; o valor
   vendido aprovado é o desempate. Dados reais do ranking.
   ============================================================ */
let raceCarSeq = 0;
function raceCarSvg(cls) {
  const gid = "race-gold-" + (++raceCarSeq);
  return `<svg class="race-car ${cls || ""}" viewBox="0 0 150 54" aria-hidden="true">
    <path d="M6 30 H34 M2 38 H30 M12 22 H36" stroke="#f2cf5c" stroke-width="3" stroke-linecap="round" opacity=".65"/>
    <path d="M38 12 h18 l4 16 H42 z" fill="#0a1428" stroke="#f2cf5c" stroke-width="2.4" stroke-linejoin="round"/>
    <rect x="34" y="7" width="30" height="7" rx="3" fill="url(#${gid})" stroke="#6e520e"/>
    <path d="M52 34 C58 22 68 16 82 15 L96 15 C104 15 110 20 116 27 L140 31 C146 32 148 36 145 39 L132 41 A15 15 0 0 0 104 41 L78 41 A15 15 0 0 0 50 41 L40 40 C34 39 34 35 40 34 Z"
      fill="url(#${gid})" stroke="#6e520e" stroke-width="1.6" stroke-linejoin="round"/>
    <defs><linearGradient id="${gid}" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#fff6d5"/><stop offset=".42" stop-color="#f2cf5c"/>
      <stop offset=".78" stop-color="#d4af37"/><stop offset="1" stop-color="#a87f1d"/></linearGradient></defs>
    <path d="M70 20 C76 14 88 12 96 16 L104 24 L76 24 C71 24 68 22 70 20 Z" fill="#0a1428"/>
    <path d="M66 17 C74 9 92 8 101 15" fill="none" stroke="#fff6d5" stroke-width="4" stroke-linecap="round"/>
    <path d="M58 31 H126" stroke="#0a1428" stroke-width="4" stroke-linecap="round" opacity=".55"/>
    <path d="M132 43 h16 M126 47 h22" stroke="#f2cf5c" stroke-width="4" stroke-linecap="round"/>
    <circle cx="64" cy="41" r="13" fill="#05070c" stroke="#2b3446" stroke-width="3"/>
    <circle cx="118" cy="41" r="13" fill="#05070c" stroke="#2b3446" stroke-width="3"/>
    <circle cx="64" cy="41" r="6" fill="none" stroke="#f2cf5c" stroke-width="3"/>
    <circle cx="118" cy="41" r="6" fill="none" stroke="#f2cf5c" stroke-width="3"/>
    <circle cx="64" cy="41" r="1.8" fill="#fff6d5"/><circle cx="118" cy="41" r="1.8" fill="#fff6d5"/>
  </svg>`;
}
const raceOrder = (rows) => (rows || []).slice().sort((a, b) =>
  ((b.goal > 0 ? b.goalPct : -1) - (a.goal > 0 ? a.goalPct : -1)) || (b.total - a.total));
function raceLaneHtml(r, i, kind, opts) {
  const isTeam = kind === "team";
  const person = isTeam ? teamById(r.teamId) : sellerById(r.sellerId);
  const team = !isTeam && r.teamId ? teamById(r.teamId) : null;
  const hasGoal = r.goal > 0;
  const progress = hasGoal ? pct(r.goalPct) : 0;
  const missing = hasGoal ? Math.max(0, r.goal - r.total) : 0;
  const over = hasGoal ? Math.max(0, r.total - r.goal) : 0;
  const tv = !!(opts && opts.tv);
  /* TV com várias colunas de pistas (equipe maior): a coluna da
     direita encurta (meta abreviada) e o "faltam" sobe para a
     linha de apoio do nome, para nada cortar nem sobrepor. */
  const tvMulti = tv && Number(opts && opts.tvCols) > 1;
  const status = !hasGoal ? "Sem meta cadastrada"
    : missing > 0 ? (tv ? `Faltam <strong>${fmtMoney(missing)}</strong>`
      : `Faltam <strong>${fmtMoney(missing)}</strong> para a meta`)
    : over > 0 ? (tv ? `🏁 Meta batida +<strong>${fmtMoney(over)}</strong>`
      : `🏁 Meta batida, <strong>${fmtMoney(over)}</strong> acima dela`)
    : "🏁 Meta batida!";
  return `<div class="race-lane ${i === 0 && hasGoal && r.total > 0 ? "race-leader" : ""} ${hasGoal && missing === 0 ? "race-finished" : ""}">
    <div class="race-who">
      <span class="race-pos p${Math.min(i + 1, 4)}">${i + 1}º</span>
      ${avatarHtml(person || { name: r.name }, "race-avatar")}
      <div class="race-name"><strong>${esc(r.name)}</strong>
        <small>${tvMulti
          ? (!hasGoal ? "Sem meta cadastrada"
            : missing > 0 ? "Faltam " + fmtMoneyShort(missing)
            : over > 0 ? "🏁 Meta batida +" + fmtMoneyShort(over) : "🏁 Meta batida!")
          : isTeam ? plural(r.count, "venda", "vendas") + " · " + plural(r.quotas, "cota", "cotas")
          : (team ? esc(team.name) + " · " : "Sem equipe · ") + "Nível " + esc(r.level || "Bronze")}${r.testCount ? ` · <span class="badge badge-test">🧪 teste</span>` : ""}</small></div>
      <div class="race-amount"><strong>${fmtMoney(r.total)}</strong>
        <small>${hasGoal ? "meta " + (tvMulti ? fmtMoneyShort(r.goal) : fmtMoney(r.goal)) + " · " + fmtPct(r.goalPct) : "sem meta"}</small></div>
    </div>
    <div class="race-track" role="img" aria-label="${esc(r.name)}: ${fmtMoney(r.total)} de ${hasGoal ? fmtMoney(r.goal) : "meta não cadastrada"}${hasGoal ? ", " + fmtPct(r.goalPct) + " da meta" : ""}">
      <span class="race-fill" style="--race-pct:${progress}"></span>
      <span class="race-mark" style="left:25%"></span><span class="race-mark" style="left:50%"></span><span class="race-mark" style="left:75%"></span>
      <span class="race-car-wrap" style="--race-pct:${progress}">${raceCarSvg()}</span>
      <span class="race-finish" aria-hidden="true"></span>
    </div>
    <div class="race-status">${status}</div>
  </div>`;
}
/* Ritmo para bater a meta da empresa no mês: por dia e por semana
   (pedido do Flavio, 2026-12-15). O ritmo semanal é o diário × 7,
   limitado ao que falta: na última semana, é vender o restante nela. */
function goalPaceText(goalMissing, daysLeft, withMonth) {
  if (!daysLeft) return "";
  const perDay = goalMissing / daysLeft;
  const perWeek = Math.min(goalMissing, perDay * 7);
  return ` · ${plural(daysLeft, "dia restante", "dias restantes")}${withMonth ? " no mês" : ""} · ritmo de ${fmtMoney(perDay)} por dia · ${fmtMoney(perWeek)} por semana`;
}
/* [tv-race-layout:start] */
/* Corrida da Meta na TV (fotos do Flavio, 2026-12-21/22): todos
   os vendedores de uma vez, pistas dividindo a altura útil e o
   desenho se ajustando sozinho conforme a equipe cresce (pedido
   dele: "ainda tem mais vendedores pra colocar"). Até 7 em uma
   coluna, 8-14 em duas, 15-21 em três, acima disso em quatro;
   equipes ao lado quando existem (sem equipe, a pista dos
   vendedores pega a largura toda, sem metade da tela vazia). */
function tvRaceLayout(sellerCount, teamCount) {
  const n = Math.max(0, Number(sellerCount) || 0);
  const t = Math.max(0, Number(teamCount) || 0);
  const sellerCols = n > 21 ? 4 : n > 14 ? 3 : n > 7 ? 2 : 1;
  const teamCols = t > 18 ? 4 : t > 12 ? 3 : t > 6 ? 2 : 1;
  const sellerRows = Math.max(1, Math.ceil(n / sellerCols));
  const teamRows = Math.max(1, Math.ceil(t / teamCols));
  return { sellerCols, sellerRows, teamCols, teamRows,
    rows: Math.max(sellerRows, teamRows), hasTeams: t > 0 };
}
/* [tv-race-layout:end] */
function corridaMetaHtml(opts) {
  const d = D(), db = d.dashboard;
  const sellers = raceOrder(d.ranking || []);
  const teams = raceOrder(d.teamRanking || []);
  const goalMissing = Math.max(0, (db.goal || 0) - (db.approvedTotal || 0));
  const isCurrentMonth = S.month === todaySP().slice(0, 7);
  const daysLeft = isCurrentMonth
    ? new Date(Number(S.month.slice(0, 4)), Number(S.month.slice(5, 7)), 0).getDate() - Number(todaySP().slice(8, 10)) + 1
    : null;
  const isTv = !!(opts && opts.tv);
  const laneLimit = opts && opts.limit ? opts.limit : null;
  /* Na TV entram TODOS (antes eram só 5 pistas e o resto sumia);
     no Painel continua o limite com o "+ N na corrida". */
  const shownSellers = isTv ? sellers : sellers.slice(0, laneLimit || 10);
  const shownTeams = isTv ? teams : teams.slice(0, laneLimit || 8);
  const raceLayout = tvRaceLayout(shownSellers.length, shownTeams.length);
  const raceCls = isTv ? ` race-tv ${raceLayout.hasTeams ? "race-has-teams" : "race-no-teams"}`
    + ` race-sellers-${raceLayout.sellerCols}col`
    + (raceLayout.rows >= 7 ? " race-dense" : raceLayout.rows >= 6 ? " race-many" : "") : "";
  const raceStyle = isTv ? ` style="--race-rows:${raceLayout.rows};--race-seller-cols:${raceLayout.sellerCols};--race-team-cols:${raceLayout.teamCols}"` : "";
  return `<section class="race${raceCls}"${raceStyle} aria-label="Corrida da Meta">
    <div class="race-beams" aria-hidden="true"></div>
    <header class="race-head">
      <div>
        <div class="race-kicker">SS Capital Prime · ${esc(monthLabel(S.month))}</div>
        <h3><span class="race-title-silver">Corrida</span> <span class="race-title-gold">da Meta</span></h3>
        <p>Posição ao vivo pelo percentual da meta de cada vendedor e de cada equipe. Só conta venda aprovada pelo administrativo.</p>
      </div>
      <div class="race-company">
        <span>Meta da empresa</span>
        <strong>${fmtMoney(db.approvedTotal)} <small>de ${fmtMoney(db.goal)}</small></strong>
        <div class="race-company-track" role="progressbar" aria-valuenow="${Math.round(pct(db.goalPct))}" aria-valuemin="0" aria-valuemax="100" aria-label="Meta da empresa: ${fmtPct(db.goalPct)} de ${fmtMoney(db.goal)}">
          <span style="width:${pct(db.goalPct)}%"></span></div>
        <small>${db.goal > 0
          ? goalMissing > 0
            ? `Faltam <strong>${fmtMoney(goalMissing)}</strong> para a meta${goalPaceText(goalMissing, daysLeft)} · ${fmtPct(db.goalPct)} alcançado`
            : `🏁 Meta da empresa batida · ${fmtPct(db.goalPct)} alcançado`
          : "Meta da empresa ainda não cadastrada."}${db.testCount ? ` · <span class="badge badge-test">🧪 inclui ${plural(db.testCount, "venda de teste", "vendas de teste")}</span>` : ""}</small>
      </div>
    </header>
    ${sellers.length || teams.length ? `<div class="race-grid">
      <div class="race-col race-col-sellers">
        <h4>${icon("gamificacao")} Vendedores na pista</h4>
        ${shownSellers.length ? `<div class="race-lanes race-lanes-sellers">${shownSellers.map((r, i) => raceLaneHtml(r, i, "seller", { ...opts, tvCols: raceLayout.sellerCols })).join("")}</div>`
          : `<p class="race-empty">Nenhum vendedor no grid ainda.</p>`}
        ${sellers.length > shownSellers.length ? `<p class="race-more">+ ${plural(sellers.length - shownSellers.length, "vendedor", "vendedores")} na corrida, no ranking completo da Gamificação.</p>` : ""}
      </div>
      ${isTv && !shownTeams.length ? "" : `<div class="race-col race-col-teams">
        <h4>${icon("equipe")} Equipes na pista</h4>
        ${shownTeams.length ? `<div class="race-lanes race-lanes-teams">${shownTeams.map((t, i) => raceLaneHtml(t, i, "team", { ...opts, tvCols: raceLayout.teamCols })).join("")}</div>`
          : `<p class="race-empty">${isGestor() ? "Crie equipes com meta própria e a disputa entre equipes entra na pista." : "O gestor ainda não criou equipes."}</p>
             ${isGestor() ? `<button class="btn btn-gold btn-sm" data-action="new-team">+ Nova equipe</button>` : ""}`}
        ${teams.length > shownTeams.length ? `<p class="race-more">+ ${plural(teams.length - shownTeams.length, "equipe", "equipes")} na corrida.</p>` : ""}
      </div>`}
    </div>` : `<div class="race-empty race-empty-big">
      <strong>O grid de largada está pronto.</strong>
      <p>${isGestor() ? "Cadastre vendedores e equipes com metas: na primeira venda aprovada, os carros entram na pista rumo à meta." : "Quando o gestor cadastrar vendedores e metas, a corrida aparece aqui."}</p>
      ${isGestor() ? `<button class="btn btn-gold btn-sm" data-action="new-seller">+ Novo vendedor</button>` : ""}
    </div>`}
    <footer class="race-foot"><span aria-hidden="true">🏁</span> Excelência <em>em resultados!</em> <span class="race-foot-brand">SS Capital Prime · Consórcios</span></footer>
  </section>`;
}
function cineLeaderHtml() {
  const ranking = D().ranking || [];
  const leader = ranking[0];
  if (!leader || !(leader.total > 0)) return `<div class="cine-leader">
    <span class="cine-leader-crown" aria-hidden="true">★</span>
    <span><strong>Líder do ciclo:</strong> pódio aberto, esperando a primeira venda aprovada.</span>
    <button class="btn cine-btn-ghost btn-sm" data-action="tab" data-tab="gamificacao">Ver a Gamificação</button>
  </div>`;
  const seller = sellerById(leader.sellerId);
  const team = leader.teamId ? teamById(leader.teamId) : null;
  return `<div class="cine-leader">
    <span class="cine-leader-crown" aria-hidden="true">★</span>
    ${avatarHtml(seller || { name: leader.name }, "cine-leader-avatar")}
    <span class="cine-leader-text"><strong>Líder do ciclo: ${esc(leader.name)}</strong> · ${fmtMoney(leader.total)}${team ? " · " + esc(team.name) : ""} · Nível ${esc(leader.level || "Bronze")}${leader.testCount ? ` · <span class="badge badge-test">🧪 teste</span>` : ""}</span>
    <button class="btn cine-btn-ghost btn-sm" data-action="tab" data-tab="gamificacao">Ver o cartaz Top 3</button>
  </div>`;
}

/* Indicadores de produção (modelados do Áurea): leads captados no mês,
   vendas reais aprovadas no mês, conversão e ticket médio. Venda de teste
   não entra — indicador de gestão é resultado real. */
function indicatorsHtml() {
  const ind = (D().dashboard && D().dashboard.indicators) || {};
  const conv = ind.conversionPct == null ? "—" : fmtPct(ind.conversionPct);
  return `<section aria-label="Indicadores de produção de ${esc(monthLabel(S.month))}">
    <h2 class="section-title">Indicadores de produção</h2>
    <div class="grid grid-4 indicators-grid">
      <div class="kpi indicator-kpi"><div class="kpi-label">${icon("leads")} Leads no mês</div>
        <div class="kpi-value">${fmtNum(ind.leadsInMonth)}</div>
        <div class="kpi-sub">captados em ${esc(monthLabel(S.month))} · ${plural(ind.leadsTotal, "lead", "leads")} na base</div></div>
      <div class="kpi indicator-kpi"><div class="kpi-label">${icon("vendas")} Vendas no mês</div>
        <div class="kpi-value">${fmtNum(ind.salesInMonth)}</div>
        <div class="kpi-sub">reais aprovadas pelo administrativo · ${fmtMoney(ind.salesTotalInMonth)}</div></div>
      <div class="kpi indicator-kpi"><div class="kpi-label">${icon("meta")} Taxa de conversão</div>
        <div class="kpi-value">${conv}</div>
        <div class="kpi-sub">vendas aprovadas ÷ leads captados no mês</div></div>
      <div class="kpi indicator-kpi"><div class="kpi-label">${icon("cota")} Ticket médio</div>
        <div class="kpi-value indicator-money">${fmtMoney(ind.ticketAverage)}</div>
        <div class="kpi-sub">valor médio por venda real aprovada no mês</div></div>
    </div>
  </section>`;
}
/* Rankings de atividade: premia esforço além de venda. Agendamento =
   reunião registrada nas atividades do lead; conversão por vendedor no mês. */
function activityRankCard(title, hint, rows, valueOf, detailOf, emptyText) {
  const shown = (rows || []).slice(0, 5);
  const max = Math.max(1, ...shown.map((r) => valueOf(r).num || 0));
  return `<section class="card activity-rank"><h3>${esc(title)}</h3><p class="hint">${esc(hint)}</p>
    ${shown.length && shown.some((r) => valueOf(r).num > 0) ? shown.map((r, i) => {
      const seller = sellerById(r.sellerId);
      const team = r.teamId ? teamById(r.teamId) : null;
      const v = valueOf(r);
      return `<div class="rank-row activity-row ${i === 0 && v.num > 0 ? "leader" : ""}">
        <span class="rank-pos p${i + 1}">${i + 1}º</span>
        ${avatarHtml(seller || { name: r.name }, "rank-avatar")}
        <div class="rank-who"><strong>${esc(r.name)}</strong>
          <small>${team ? esc(team.name) + " · " : "Sem equipe · "}${esc(detailOf(r))}</small>
          ${v.num > 0 ? `<div class="rank-bar gold" role="img" aria-label="${esc(r.name)}: ${esc(v.label)}"><div style="width:${(v.num / max) * 100}%"></div></div>` : ""}</div>
        <div class="rank-val"><strong>${esc(v.label)}</strong></div>
      </div>`;
    }).join("") : emptyState(title, emptyText, "atividades", ctaTab("leads", canWrite() ? "Registrar no lead" : "Ver os leads"))}
  </section>`;
}
function activityRankingsHtml() {
  const ar = D().activityRankings || { appointments: [], visits: [], conversion: [] };
  return `<h2 class="section-title">Rankings de atividade</h2>
  <p class="muted" style="margin:-4px 2px 14px">Esforço também premia: agendamentos, visitas e conversão de cada vendedor em ${esc(monthLabel(S.month))}, além do ranking de vendas.</p>
  <div class="grid grid-3 activity-ranks">
    ${activityRankCard("Agendamentos", "Reuniões registradas nas atividades dos leads no mês.", ar.appointments,
      (r) => ({ num: r.appointments, label: plural(r.appointments, "reunião", "reuniões") }),
      (r) => `${plural(r.visits, "visita", "visitas")} · ${plural(r.activities, "atividade", "atividades")} no mês`,
      "Registre reuniões nas atividades do lead e o ranking de agendamentos ganha vida.")}
    ${activityRankCard("Visitas", "Visitas registradas nas atividades dos leads no mês.", ar.visits,
      (r) => ({ num: r.visits, label: plural(r.visits, "visita", "visitas") }),
      (r) => `${plural(r.appointments, "reunião", "reuniões")} · ${plural(r.activities, "atividade", "atividades")} no mês`,
      "Registre visitas nas atividades do lead e o ranking de visitas ganha vida.")}
    ${activityRankCard("Conversão", "Vendas reais aprovadas ÷ leads captados do vendedor no mês.", ar.conversion,
      (r) => ({ num: r.conversionPct || 0, label: r.conversionPct == null ? "—" : fmtPct(r.conversionPct) }),
      (r) => `${plural(r.sales, "venda", "vendas")} · ${plural(r.leads, "lead", "leads")} no mês`,
      "Com leads captados e vendas aprovadas no mês, a conversão de cada vendedor aparece aqui.")}
  </div>`;
}

/* ============================================================
   PAINEL
   ============================================================ */
/* Dashboard cinematográfico (Painel e Modo TV reaproveitam o mesmo).
   No Modo TV (opts.tv) as logos internas do card saem: fica só a logo
   do topo da TV, sem duplicar (decisão do Flavio, 2026-12-15). */
function cineDashboardHtml(opts) {
  const d = D(), db = d.dashboard;
  const fu = d.followUps || { overdue: [], today: [], next7: [], noDate: [] };
  const fuPending = fu.overdue.length + fu.today.length;
  const goalMissing = Math.max(0, (db.goal || 0) - (db.approvedTotal || 0));
  const isCurrentMonth = S.month === todaySP().slice(0, 7);
  const daysLeft = isCurrentMonth
    ? new Date(Number(S.month.slice(0, 4)), Number(S.month.slice(5, 7)), 0).getDate() - Number(todaySP().slice(8, 10)) + 1
    : null;
  const goalLine = !(db.goal > 0) ? "Meta da empresa ainda não cadastrada."
    : goalMissing > 0
      ? `Faltam <strong>${fmtMoney(goalMissing)}</strong> para a meta${goalPaceText(goalMissing, daysLeft, true)}.`
      : `🏁 Meta batida${db.approvedTotal > db.goal ? `, com <strong>${fmtMoney(db.approvedTotal - db.goal)}</strong> acima dela` : ""}. Pra cima!`;
  const confetti = Array.from({ length: 18 }, (_, i) =>
    `<span style="--x:${(i * 41) % 100}%;--d:${(i % 7) * 0.8}s;--t:${6 + (i % 4)}s;--r:${(i * 67) % 360}deg"></span>`).join("");
  return `
  <section class="cine" aria-label="Dashboard cinematográfico SS Capital Prime">
    <div class="poster-beams" aria-hidden="true"></div>
    <div class="poster-confetti" aria-hidden="true">${confetti}</div>
    <header class="cine-head">
      ${opts && opts.tv ? `<div class="poster-brand poster-brand-tv-spacer" aria-hidden="true"></div>` : `<div class="poster-brand">${brandLogoHtml("poster-brand-logo", { static: true })}</div>`}
      <div class="cine-title-wrap">
        ${crownSvg("cine-crown")}
        <div class="poster-plaque cine-title-plaque"><h2><span class="poster-title-silver">Dashboard</span> <span class="poster-title-gold">do Ciclo</span></h2></div>
        <div class="poster-ribbon"><span aria-hidden="true">★</span><span class="poster-sub">Resultado ao vivo</span><span aria-hidden="true">★</span></div>
        <div class="poster-kicker">${esc(monthLabel(S.month))} · só venda aprovada conta</div>
      </div>
      <div class="poster-script" aria-hidden="true">Juntos<br>vamos ainda<br><em>mais longe!</em></div>
    </header>
    <div class="cine-main">
      <div class="cine-numbers">
        <div class="cine-label">${icon("meta")} Vendido aprovado no mês</div>
        <div class="cine-value" ${fitMoneyStyle(db.approvedTotal, opts && opts.tv ? 132 : 56, 6, true)}>${fmtMoney(db.approvedTotal)}</div>
        <div class="cine-goal-line">Meta da empresa: <strong>${fmtMoney(db.goal)}</strong> · <strong>${fmtPct(db.goalPct)}</strong> alcançado${db.testCount ? ` · <span class="badge badge-test">🧪 inclui ${plural(db.testCount, "venda de teste", "vendas de teste")}</span>` : ""}</div>
        <div class="cine-progress" role="progressbar" aria-valuenow="${Math.round(pct(db.goalPct))}" aria-valuemin="0" aria-valuemax="100" aria-label="Progresso da meta da empresa: ${fmtPct(db.goalPct)} de ${fmtMoney(db.goal)}"><span style="width:${pct(db.goalPct)}%"></span></div>
        <p class="cine-missing">${goalLine}</p>
        <div class="cine-chips">
          <span>${plural(db.quotas, "cota aprovada", "cotas aprovadas")}</span>
          <span>${plural(db.approvedCount, "venda aprovada", "vendas aprovadas")}</span>
          <span>${plural(db.pendingCount, "aguardando o administrativo", "aguardando o administrativo")}</span>
          <span>${plural(fuPending, "retorno pendente", "retornos pendentes")}</span>
        </div>
        ${db.pendingCount ? `<div class="cine-actions">
          <button class="btn cine-btn-ghost btn-sm" data-action="tab" data-tab="administrativo">Ver a fila do administrativo</button>
        </div>` : ""}
        ${cineLeaderHtml()}
      </div>
    </div>
    <div class="poster-foot cine-foot">
      <span class="poster-foot-trophy">${trophySvg("gold")}</span>
      <p class="poster-phrase">Excelência <em>em resultados!</em></p>
      ${opts && opts.tv ? "" : `<div class="poster-brand poster-brand-foot">${brandLogoHtml("poster-brand-logo", { static: true })}</div>`}
    </div>
  </section>
`;
}
function viewPainel() {
  const d = D(), db = d.dashboard;
  const fu = d.followUps || { overdue: [], today: [], next7: [], noDate: [] };
  const fuPending = fu.overdue.length + fu.today.length;
  const funnelMax = Math.max(1, ...(db.funnel || []).map((f) => f.count));
  return `
  ${cineDashboardHtml()}
  ${rankNotificationsHtml()}
  ${remindersSummaryHtml()}
  ${corridaMetaHtml()}
  ${indicatorsHtml()}
  <div class="grid grid-3" style="margin-top:16px">
    <div class="kpi"><div class="kpi-label">${icon("cota")} Cotas aprovadas</div>
      <div class="kpi-value">${fmtNum(db.quotas)}</div>
      <div class="kpi-sub">${plural(db.approvedCount, "venda aprovada", "vendas aprovadas")} em ${esc(monthLabel(S.month))}</div></div>
    <div class="kpi"><div class="kpi-label">${icon("administrativo")} Aguardando o administrativo</div>
      <div class="kpi-value">${fmtNum(db.pendingCount)}</div>
      <div class="kpi-sub">${db.pendingCount ? plural(db.pendingCount, "venda esperando", "vendas esperando") + " conferência para entrar no ranking." : "Nenhuma venda esperando conferência."}</div>
      ${db.pendingCount ? `<button class="btn btn-royal btn-sm" style="margin-top:10px" data-action="tab" data-tab="administrativo">Ver a fila</button>` : ""}</div>
    <div class="kpi"><div class="kpi-label">${icon("retornos")} Retornos pendentes</div>
      <div class="kpi-value">${fmtNum(fuPending)}</div>
      <div class="kpi-sub">${plural(fu.overdue.length, "atrasado", "atrasados")} · ${fmtNum(fu.today.length)} para hoje · ${fmtNum(fu.next7.length)} nos próximos 7 dias</div>
      ${fuPending ? `<button class="btn btn-royal btn-sm" style="margin-top:10px" data-action="tab" data-tab="retornos">Fazer retornos</button>` : ""}</div>
  </div>
  <div class="grid grid-2" style="margin-top:16px">
    <section class="card"><h3>Funil de leads</h3><p class="hint">Quantos clientes estão em cada etapa agora.</p>
      ${(db.funnel || []).some((f) => f.count > 0)
        ? db.funnel.map((f) => `<div class="funnel-row"><span><strong>${esc(STAGES[f.stage] || f.stage)}</strong></span>
            <div class="funnel-bar" role="img" aria-label="${esc(STAGES[f.stage] || f.stage)}: ${plural(f.count, "lead", "leads")}, crédito desejado de ${fmtMoney(f.credit)}"><div style="width:${(f.count / funnelMax) * 100}%"></div></div>
            <span class="small muted" title="Crédito desejado nesta etapa: ${fmtMoney(f.credit)}">${plural(f.count, "lead", "leads")} · Crédito desejado ${fmtMoneyShort(f.credit)}</span></div>`).join("")
        : emptyState("Nenhum lead ainda", canWrite() ? "Cadastre o primeiro lead e o funil começa a se movimentar." : "Ainda não há leads cadastrados. O administrativo acompanha o funil por aqui, em leitura.", "leads", canWrite() ? ctaAction("new-lead", "+ Novo lead") : ctaTab("leads", "Ver os leads"))}
    </section>
    <section class="card"><h3>Movimento recente</h3><p class="hint">Últimas movimentações registradas no CRM.</p>
      ${(db.recent || []).length ? db.recent.map((r) => `<div class="recent-item">
          <span class="recent-dot">${icon(r.type === "sale" ? "vendas" : r.type === "activity" ? "atividades" : r.type === "survey" ? "levantamento" : "leads")}</span>
          <div><div>${esc(r.label)}</div><small class="muted">${fmtDateTime(r.at)}</small></div></div>`).join("")
        : emptyState("Nada por aqui ainda", canWrite() ? "Registre o primeiro lead, uma atividade ou um fechamento e o movimento aparece aqui." : "Quando leads, vendas e atividades forem registrados, o movimento aparece aqui.", "relogio", canWrite() ? ctaAction("new-lead", "+ Novo lead") : ctaTab("leads", "Ver os leads"))}
    </section>
  </div>
  <div style="margin-top:16px">${referralsHtml()}</div>`;
}

function levelBadge(level) {
  const map = { Diamante: "level-diamante", Ouro: "level-ouro", Prata: "level-prata", Bronze: "level-bronze" };
  return `<span class="badge ${map[level] || "level-bronze"}">${esc(level || "Bronze")}</span>`;
}
function rankRowHtml(r, i) {
  const team = r.teamId ? teamById(r.teamId) : null;
  const seller = sellerById(r.sellerId);
  const leader = D().ranking[0] ? D().ranking[0].total : 0;
  const missing = i >= 3 && D().ranking[2] ? D().ranking[2].total - r.total : 0;
  const rel = leader > 0 ? Math.max(0, Math.min(100, (r.total / leader) * 100)) : 0;
  return `<div class="rank-row ${i === 0 && r.total > 0 ? "leader" : ""}">
    <span class="rank-pos p${i + 1}">${i + 1}º</span>
    ${avatarHtml(seller || { name: r.name }, "rank-avatar")}
    <div class="rank-who"><strong>${esc(r.name)}</strong> ${levelBadge(r.level)} ${r.testCount ? `<span class="badge badge-test">🧪 inclui venda de teste</span>` : ""}
      <small>${team ? esc(team.name) + " · " : ""}${plural(r.count, "venda", "vendas")} · ${plural(r.quotas, "cota", "cotas")} · ${fmtPct(r.goalPct)} da meta${r.growthPct != null ? " · " + (r.growthPct >= 0 ? "▲ " : "▼ ") + fmtPct(Math.abs(r.growthPct)) + " vs. mês anterior" : ""}${missing > 0 ? " · faltam " + fmtMoney(missing) + " para o pódio" : ""}</small>
      ${r.total > 0 ? `<div class="rank-bar" role="img" aria-label="${esc(r.name)} vendeu ${fmtMoney(r.total)}, ${fmtPct(rel)} do valor do líder"><div style="width:${rel}%"></div></div>` : ""}</div>
    <div class="rank-val"><strong>${fmtMoney(r.total)}</strong><small>meta ${fmtMoney(r.goal)}</small></div>
  </div>`;
}

/* ============================================================
   GAMIFICAÇÃO — cartaz premium TOP 3 DO CICLO
   ============================================================ */
/* Cartaz Top 3 do Ciclo (Gamificação e Modo TV reaproveitam o mesmo).
   No Modo TV (opts.tv) as logos internas do cartaz saem: fica só a
   logo do topo da TV, sem duplicar (decisão do Flavio, 2026-12-15). */
function top3PosterHtml(opts) {
  const d = D();
  const ranking = d.ranking || [];
  const totalApproved = ranking.reduce((s, r) => s + (r.total || 0), 0);
  const totalQuotas = ranking.reduce((s, r) => s + (r.quotas || 0), 0);
  const hasSales = totalApproved > 0;
  /* "Melhor crescimento" é de quem realmente teve a maior alta no ciclo */
  const growthLeader = ranking
    .filter((r) => r.growthPct != null && r.growthPct > 0)
    .sort((a, b) => b.growthPct - a.growthPct)[0] || null;
  const medals = [
    { cls: "first", metal: "gold", pos: "1º", place: "1º lugar" },
    { cls: "second", metal: "silver", pos: "2º", place: "2º lugar" },
    { cls: "third", metal: "bronze", pos: "3º", place: "3º lugar" }
  ];
  /* Foto real do vendedor dentro da medalha (louros em volta), com a
     posição em selo embaixo — Gamificação e Modo TV mostram quem é o
     campeão sem crescer o cartão nem esconder o nome. Sem foto,
     iniciais elegantes; lugar aberto mantém a placa do número. */
  const medalHtml = (m, r) => {
    const seller = r && r.sellerId ? sellerById(r.sellerId) : null;
    const photo = seller && seller.photo ? (safeUrl(seller.photo) || null) : null;
    if (!r) return `<div class="podium-medal">${laurelSvg(m.metal)}<div class="podium-plaque"><span class="podium-pos">${m.pos}</span><span class="podium-stars" aria-hidden="true">★★★</span></div></div>`;
    return `<div class="podium-medal">${laurelSvg(m.metal)}<div class="podium-plaque podium-plaque-photo">${photo
      ? `<img src="${esc(photo)}" alt="Foto de ${esc(r.name)}">`
      : `<span class="podium-initials" aria-hidden="true">${esc(initials(r.name))}</span>`}<span class="podium-pos-badge">${m.pos}</span></div></div>`;
  };
  const ghostCard = (m) => `<div class="podium-card ghost ${m.cls}">
      ${medalHtml(m)}
      <div class="podium-name">Lugar aberto</div>
      <div class="podium-team">Aguardando o próximo campeão</div>
      <div class="podium-value-label">${m.cls === "first" ? "Campanha do ciclo" : "Valor do ciclo"}</div>
      <div class="podium-value" ${fitMoneyStyle(0, opts && opts.tv ? (m.cls === "first" ? 66 : 56) : (m.cls === "first" ? 48 : 41), 30)}>${fmtMoney(0)}</div>
      <div class="podium-disc" aria-hidden="true"></div>
    </div>`;
  const podiumCard = (r, m) => {
    if (!r) return ghostCard(m);
    const leaderTotal = ranking[0] ? ranking[0].total || 0 : 0;
    const gapToLeader = m.cls !== "first" && leaderTotal > (r.total || 0) ? leaderTotal - r.total : 0;
    const team = r.teamId ? teamById(r.teamId) : null;
    const badges = [
      r.testCount ? `<span class="badge badge-test">🧪 inclui venda de teste</span>` : "",
      growthLeader && growthLeader.sellerId === r.sellerId
        ? `<span class="badge badge-growth">✓ Melhor crescimento ▲ ${fmtPct(r.growthPct)}</span>` : "",
      r.goal > 0 && r.goalPct >= 100 ? `<span class="badge badge-goal">✓ Bateu a meta</span>` : ""
    ].join("");
    return `<article class="podium-card ${m.cls}" aria-label="${m.place}: ${esc(r.name)}">
      ${medalHtml(m, r)}
      <div class="podium-name">${esc(r.name)}</div>
      <div class="podium-team">${team ? esc(team.name) : "Sem equipe"} - Nível ${esc(r.level || "Bronze")}</div>
      <div class="podium-value-label">${m.cls === "first" ? "Campanha do ciclo" : "Valor do ciclo"}</div>
      <div class="podium-value" ${fitMoneyStyle(r.total, opts && opts.tv ? (m.cls === "first" ? 66 : 56) : (m.cls === "first" ? 48 : 41), 30)}>${fmtMoney(r.total)}</div>
      ${badges ? `<div class="podium-badges">${badges}</div>` : ""}
      <div class="podium-details">
        <span>${plural(r.count, "venda", "vendas")} · ${plural(r.quotas, "cota", "cotas")}</span>
        ${r.growthPct != null ? `<span>${r.growthPct >= 0 ? "▲" : "▼"} ${fmtPct(Math.abs(r.growthPct))} vs. mês anterior</span>` : ""}
        ${r.goal > 0 ? `<span class="podium-goal">Meta ${fmtMoney(r.goal)} · <strong class="podium-goal-pct">${fmtPct(r.goalPct)}</strong></span>
        <span class="progress podium-progress" role="progressbar" aria-valuenow="${Math.round(pct(r.goalPct))}" aria-valuemin="0" aria-valuemax="100" aria-label="Meta de ${esc(r.name)}"><span style="width:${pct(r.goalPct)}%"></span></span>` : ""}
        ${gapToLeader > 0 ? `<span class="podium-gap">Faltam <strong>${fmtMoney(gapToLeader)}</strong> para o 1º lugar</span>`
          : m.cls === "first" && r.total > 0 ? `<span class="podium-gap podium-gap-leader">★ Liderando o ciclo</span>` : ""}
      </div>
      <div class="podium-disc" aria-hidden="true"></div>
    </article>`;
  };
  const order = [ranking[1], ranking[0], ranking[2]];
  const orderMedals = [medals[1], medals[0], medals[2]];
  const ghostOrder = [medals[1], medals[0], medals[2]];
  const posterBody = hasSales
    ? `<div class="poster-chips">
         <span>${plural(ranking.length, "vendedor", "vendedores")} na disputa</span>
         <span>${plural(totalQuotas, "cota vendida", "cotas vendidas")} no ciclo</span>
         <span>${fmtMoney(totalApproved)} ${Number(totalQuotas) === 1 ? "aprovado" : "aprovados"}</span>
       </div>
       <div class="podium">${order.map((r, i) => podiumCard(r, orderMedals[i])).join("")}<div class="poster-floor" aria-hidden="true"></div></div>`
    : `<div class="podium podium-ghost">${ghostOrder.map(ghostCard).join("")}<div class="poster-floor" aria-hidden="true"></div></div>
       <div class="poster-empty">
         <strong>${ranking.length ? "O pódio está esperando a primeira venda aprovada" : "O pódio está pronto para a estreia"}</strong>
         <p>${ranking.length
           ? "Assim que o administrativo aprovar a primeira venda do ciclo, o campeão sobe ao pódio com coroa, louros e troféu."
           : "Cadastre a equipe e os vendedores; na primeira venda aprovada, o Top 3 do Ciclo ganha vida aqui."}</p>
         <div class="poster-empty-actions">
           ${ranking.length ? (canWrite() ? ctaAction("new-sale", "Fechamento ganho") : ctaTab("vendas", "Ver as vendas")) : (isGestor() ? ctaAction("new-seller", "+ Novo vendedor") : ctaTab("equipe", "Ver a equipe"))}
           ${ranking.length ? ctaTab("equipe", "Ver a equipe") : ""}
         </div>
       </div>`;
  const confetti = Array.from({ length: 26 }, (_, i) =>
    `<span style="--x:${(i * 37) % 100}%;--d:${(i % 9) * 0.7}s;--t:${5.5 + (i % 5)}s;--r:${(i * 53) % 360}deg"></span>`).join("");
  return `
  <section class="poster" aria-label="Cartaz Top 3 do Ciclo">
    <div class="poster-beams" aria-hidden="true"></div>
    <div class="poster-confetti" aria-hidden="true">${confetti}</div>
    <div class="poster-head">
      ${opts && opts.tv ? `<div class="poster-brand poster-brand-tv-spacer" aria-hidden="true"></div>` : `<div class="poster-brand">${brandLogoHtml("poster-brand-logo")}</div>`}
      <div class="poster-title-wrap">
        ${crownSvg("poster-crown")}
        <div class="poster-plaque"><h2 aria-label="Top 3 do Ciclo"><span class="poster-title-silver">TOP</span> <span class="poster-title-gold">3 DO CICLO</span></h2></div>
        <div class="poster-ribbon"><span aria-hidden="true">★</span><span class="poster-sub">Ranking das Premiações</span><span aria-hidden="true">★</span></div>
        <div class="poster-kicker">Ranking de vendedores · ${esc(monthLabel(S.month))}</div>
      </div>
      <div class="poster-script" aria-hidden="true">Juntos<br>vamos ainda<br><em>mais longe!</em></div>
    </div>
    ${posterBody}
    <div class="poster-foot">
      <span class="poster-foot-trophy">${trophySvg("gold")}</span>
      <p class="poster-phrase">Excelência <em>em resultados!</em></p>
      ${opts && opts.tv ? "" : `<div class="poster-brand poster-brand-foot">${brandLogoHtml("poster-brand-logo")}</div>`}
    </div>
  </section>
`;
}
function viewGamificacao() {
  const d = D();
  const ranking = d.ranking || [];
  const top5 = ranking.slice(0, 5);
  const teamLeaderTotal = (d.teamRanking || [])[0] ? d.teamRanking[0].total : 0;
  const testSales = (d.sales || []).filter((s) => s.isTest);
  return `
  ${isGestor() ? `<div class="toolbar test-sale-bar">
      <span class="badge badge-test">🧪 Só para o gestor</span>
      <span class="muted small" style="flex:1 1 260px">Quer ver o pódio e a comemoração funcionando sem fechar venda de verdade? Registre uma venda de teste: ela entra na Gamificação na hora, marcada como teste, e você exclui depois na aba Vendas.</span>
      <button class="btn btn-test" data-action="new-test-sale">🧪 Registrar venda de teste</button>
    </div>` : ""}
  ${testSales.length ? `<div class="test-sale-warning" role="alert">⚠ Há ${plural(testSales.length, "venda de teste contando", "vendas de teste contando")} neste ranking. É só teste da Gamificação — exclua na aba Vendas quando terminar, para não confundir com resultado real.</div>` : ""}
  ${top3PosterHtml()}
  <div class="grid grid-2" style="margin-top:18px">
    <section class="card"><h3>Top 5 do mês</h3><p class="hint">Pelo valor de vendas aprovadas pelo administrativo. Níveis: Prata a partir de R$ 500.000,00 · Ouro a partir de R$ 1.500.000,00 · Diamante a partir de R$ 3.000.000,00.</p>
      ${top5.length ? top5.map((r, i) => rankRowHtml(r, i)).join("")
        : emptyState("Sem vendedores ainda", isGestor() ? "Cadastre os vendedores e o Top 5 aparece aqui." : "O gestor ainda não cadastrou os vendedores.", "gamificacao", isGestor() ? ctaAction("new-seller", "+ Novo vendedor") : ctaTab("equipe", "Ver a equipe"))}
    </section>
    <section class="card"><h3>Ranking das Equipes</h3><p class="hint">Pelo total aprovado da equipe no mês. Vendedor sem equipe não entra nesta disputa.</p>
      ${(d.teamRanking || []).length ? d.teamRanking.map((t, i) => {
        const team = teamById(t.teamId);
        const missing = i > 0 && teamLeaderTotal > t.total ? teamLeaderTotal - t.total : 0;
        const rel = teamLeaderTotal > 0 ? Math.max(0, Math.min(100, (t.total / teamLeaderTotal) * 100)) : 0;
        return `<div class="rank-row ${i === 0 && t.total > 0 ? "leader" : ""}"><span class="rank-pos p${i + 1}">${i + 1}º</span>
          ${avatarHtml(team || { name: t.name }, "rank-avatar")}
          <div class="rank-who"><strong>${esc(t.name)}</strong> ${i === 0 && t.total > 0 ? `<span class="badge badge-gold">★ Equipe líder</span>` : ""} ${t.testCount ? `<span class="badge badge-test">🧪 inclui venda de teste</span>` : ""} ${t.goal > 0 && t.goalPct >= 100 ? `<span class="badge badge-ok">✓ Bateu a meta</span>` : ""}
            <small>${plural(t.count, "venda", "vendas")} · ${plural(t.quotas, "cota", "cotas")}${t.bestSellerId && t.total > 0 ? " · melhor vendedor: " + esc(sellerName(t.bestSellerId)) : ""} · ${fmtPct(t.goalPct)} da meta de ${fmtMoney(t.goal)}${missing > 0 ? " · faltam " + fmtMoney(missing) + " para a liderança" : ""}</small>
            ${t.total > 0 ? `<div class="rank-bar gold" role="img" aria-label="Equipe ${esc(t.name)} vendeu ${fmtMoney(t.total)}, ${fmtPct(rel)} do valor da equipe líder"><div style="width:${rel}%"></div></div>` : ""}</div>
          <div class="rank-val"><strong>${fmtMoney(t.total)}</strong><small>meta ${fmtMoney(t.goal)}</small></div></div>`;
      }).join("") : emptyState("Sem equipes ainda", isGestor() ? "Crie equipes, vincule os vendedores e a disputa entre equipes começa." : "O gestor ainda não criou equipes.", "equipe", isGestor() ? ctaAction("new-team", "+ Nova equipe", "btn-royal") : ctaTab("equipe", "Ver a equipe"))}
    </section>
  </div>
  ${activityRankingsHtml()}`;
}



/* Ranking de Publicações do ciclo no Modo TV (pedido do Flavio,
   2026-12-19): quem mais publicou no ciclo, quem está entregando a
   meta de 50/dia e o saldo devedor — zera a cada ciclo novo, igual
   ao restante da TV. Números vêm do servidor (publications.cycle),
   os mesmos da aba Publicações; sem dado de cliente/comissão. */
/* [tv-pub-layout:start] */
function tvPublicationsLayout(count) {
  const n = Math.max(0, Number(count) || 0);
  const cols = n > 24 ? 4 : n > 16 ? 3 : n > 8 ? 2 : 1;
  return { cols, rowsPerCol: Math.max(1, Math.ceil(n / cols)),
    density: cols === 4 ? "tv-pub-dense4" : cols === 3 ? "tv-pub-dense3"
      : cols === 2 ? "tv-pub-dense"
      : n > 5 ? "tv-pub-compact" : "tv-pub-roomy" };
}
/* [tv-pub-layout:end] */
function tvPublicationsHtml() {
  const pub = pubData();
  const cycle = pub.cycle || {};
  const rows = Array.isArray(cycle.rows) ? cycle.rows
    : ((pub.chart && pub.chart.mes && pub.chart.mes.rows) || []).map((r) => {
      const sum = pubSummaryOf(r.sellerId);
      return { ...r, expected: 0, goalDays: 0, goalHitDays: 0,
        deliveryPct: null, balance: sum ? sum.balance : 0 };
    });
  /* Foto do Flavio na estreia (2026-12-21): só 4 apareciam, com
     sobreposição e o resto cortado. Agora TODOS entram de uma vez:
     até 8 em uma coluna, 9–16 em duas, acima disso em três, e as
     linhas dividem a altura da tela (CSS .tv-pub-* no fim do
     styles.css) sem rolamento nem corte. */
  const shown = rows;
  const pubLayout = tvPublicationsLayout(shown.length);
  const pubRowsPerCol = pubLayout.rowsPerCol;
  const pubDensity = pubLayout.density;
  const max = Math.max(1, ...rows.map((r) => r.total || 0));
  const teamTotal = rows.reduce((acc, r) => acc + (r.total || 0), 0);
  const leader = rows.find((r) => r.total > 0);
  const shortLabel = { tiktok: "TikTok", facebook: "Facebook",
    instagram: "Instagram", whatsapp: "WhatsApp", outras: "Outras" };
  const legend = PUB_CHANNELS.map(([, label, color]) =>
    `<span class="tv-pub-legend-item"><span class="pub-dot" style="background:${color}"></span>${esc(label)}</span>`).join("");
  const body = shown.length ? shown.map((r, i) => {
    const seller = sellerById(r.sellerId);
    const segments = PUB_CHANNELS.map(([id, label, color]) => {
      const value = (r.channels && r.channels[id]) || 0;
      if (!value) return "";
      return `<span class="pub-seg" style="width:${(value / max) * 100}%;background:${color}" title="${esc(label)}: ${fmtNum(value)}"></span>`;
    }).join("");
    const delivered = r.expected > 0 && r.deliveryPct != null && r.deliveryPct >= 100;
    const badges = [
      i === 0 && r.total > 0 ? `<span class="tv-pub-badge gold">★ Líder de publicações</span>` : "",
      delivered ? `<span class="tv-pub-badge ok">✓ Meta entregue</span>` : "",
      !r.total ? `<span class="tv-pub-badge warn">Sem lançamento no ciclo</span>` : "",
      r.active === false ? `<span class="tv-pub-badge">Desligado</span>` : "",
    ].join("");
    const goalText = r.goalDays > 0
      ? `${fmtNum(r.goalHitDays)}/${fmtNum(r.goalDays)} ${r.goalDays === 1 ? "dia" : "dias"} de meta batida`
        + (r.deliveryPct != null ? ` · ${fmtPct(r.deliveryPct)} do esperado` : "")
      : "sem meta cobrada no ciclo ainda";
    const balanceText = r.balance > 0
      ? `saldo devedor ${fmtNum(r.balance)}` : "sem saldo devedor";
    return `<div class="tv-pub-row ${i === 0 && r.total > 0 ? "leader" : ""} ${!r.total ? "zero" : ""}">
      <span class="tv-pub-pos p${Math.min(i + 1, 4)}">${i + 1}º</span>
      ${avatarHtml(seller || { name: r.name }, "tv-pub-avatar")}
      <div class="tv-pub-main">
        <div class="tv-pub-name"><strong>${esc(r.name)}</strong>${badges}</div>
        <div class="tv-pub-track" role="img" aria-label="${esc(r.name)}: ${fmtNum(r.total)} publicações no ciclo">${segments}</div>
        <div class="tv-pub-sub">${PUB_CHANNELS.map(([id]) =>
          `${esc(shortLabel[id])} <strong>${fmtNum((r.channels && r.channels[id]) || 0)}</strong>`).join(" · ")}</div>
      </div>
      <div class="tv-pub-metrics">
        <div class="tv-pub-total"><strong>${fmtNum(r.total)}</strong><small>publicações no ciclo</small></div>
        <span>${esc(goalText)}</span>
        <span class="${r.balance > 0 ? "tv-pub-debt" : ""}">${esc(balanceText)}</span>
      </div>
    </div>`;
  }).join("") : `<div class="tv-pub-empty">
      <strong>O ranking de publicações está pronto.</strong>
      <p>Cadastre os vendedores na aba Equipe: cada lançamento das publicações do dia entra aqui, e o ranking zera a cada ciclo novo.</p>
    </div>`;
  return `<section class="tv-pub ${pubDensity}" style="--tv-pub-rows:${pubRowsPerCol}" aria-label="Ranking de Publicações do Ciclo">
    <header class="tv-pub-head">
      <div>
        <div class="race-kicker">SS Capital Prime · ${esc(monthLabel(S.month))}</div>
        <h3><span class="race-title-silver">Ranking de</span> <span class="race-title-gold">Publicações</span></h3>
        <p>Quem mais publicou no ciclo e quem está entregando a meta de ${fmtNum(pub.dailyGoal || 50)} por dia. Zera a cada ciclo novo.</p>
      </div>
      <div class="tv-pub-company">
        <span>Publicações da equipe no ciclo</span>
        <strong>${fmtNum(teamTotal)}</strong>
        <small>${leader ? `Líder: <strong>${esc(leader.name)}</strong> · ${fmtNum(leader.total)} publicações`
          : "Pódio aberto: esperando o primeiro lançamento do ciclo."}</small>
      </div>
    </header>
    <div class="tv-pub-legend">${legend}</div>
    <div class="tv-pub-rows">${body}</div>
    <footer class="race-foot"><span aria-hidden="true">📣</span> Excelência <em>em resultados!</em> <span class="race-foot-brand">SS Capital Prime · Consórcios</span></footer>
  </section>`;
}


/* ============================================================
   ROLETA DE PREMIAÇÃO — caixa misteriosa (pedido do Flavio,
   2026-12-29). Mora na aba Premiação (só gestor) e como tela da
   TV depois do Ranking de Publicações. O gestor gira no notebook
   e a TV mostra o MESMO giro ao vivo: o servidor sorteia antes,
   manda início/duração/índice da fatia (SSE + consulta) e cada
   tela anima sincronizada pelo relógio do servidor. Nenhuma fatia
   mostra premiação — só caixinha com "?" e nome de suspense; o
   prêmio secreto só sai quando a caixa abre, no fim do giro.
   Tempo de giro editável pelo gestor (padrão 20 s, 5 a 60 s),
   cravado em qualquer aparelho: o ajuste "reduzir movimento"
   acalma a decoração, NUNCA encurta o giro (bug que o Flavio
   pegou na prévia fora do CRM).
   ============================================================ */
/* [roulette-math:start] */
/* Tempo de giro editável pelo gestor (Flavio, 2026-12-30): padrão
   20 s, de 5 a 60 s. Cada giro grava a sua duração no servidor e
   notebook/TV animam esse tempo — cronômetro, frases, sons e
   desaceleração acompanham, encaixando na fatia sorteada. */
const ROULETTE_DURATION_MS = 20000;
const ROULETTE_MIN_DURATION_MS = 5000;
const ROULETTE_MAX_DURATION_MS = 60000;
const ROULETTE_TURNS = 22;
const ROULETTE_SUSPENSE = ["Caixa Misteriosa", "Prêmio Misterioso",
  "O Que Será?", "Surpresa da SS", "Caixa Surpresa", "Prêmio Secreto",
  "Mistério", "Revelação"];
function rouletteDurationMs(value) {
  const ms = Number(value && typeof value === "object"
    ? value.durationMs : value);
  if (!Number.isFinite(ms) || ms <= 0) return ROULETTE_DURATION_MS;
  return Math.max(ROULETTE_MIN_DURATION_MS,
    Math.min(ROULETTE_MAX_DURATION_MS, Math.round(ms / 1000) * 1000));
}
function rouletteTurns(durationMs) {
  /* Voltas proporcionais ao tempo (22 nos 20 s aprovados): giro
     curto não vira borrão e giro longo não fica lento demais. */
  return Math.max(6, Math.min(40,
    Math.round(ROULETTE_TURNS * rouletteDurationMs(durationMs)
      / ROULETTE_DURATION_MS)));
}
function rouletteFinalAngle(sliceCount, prizeIndex, landingOffset, durationMs) {
  const n = Math.max(4, Math.min(16, Number(sliceCount) || 8));
  const seg = 360 / n;
  const idx = Math.max(0, Math.min(n - 1, Number(prizeIndex) || 0));
  const off = Math.max(-0.32, Math.min(0.32, Number(landingOffset) || 0));
  /* Fatias desenhadas a partir do topo, no sentido horário; o
     ponteiro fica no topo. A rotação final alinha o centro da
     fatia sorteada (com folga do encaixe) exatamente no ponteiro. */
  return rouletteTurns(durationMs) * 360 - ((idx + 0.5 + off) * seg);
}
function rouletteAngleAt(elapsedMs, sliceCount, prizeIndex, landingOffset,
    durationMs) {
  const duration = rouletteDurationMs(durationMs);
  const finalAngle = rouletteFinalAngle(sliceCount, prizeIndex,
    landingOffset, duration);
  const p = Math.max(0, Math.min(1, (Number(elapsedMs) || 0) / duration));
  /* Sai extremamente rápido e desacelera gradual: nos últimos
     segundos rasteja prêmio por prêmio até encaixar. */
  const eased = 1 - Math.pow(1 - p, 2.6);
  return finalAngle * eased;
}
/* Reta final (torcida/tambores/frase): 5,5 s nos 20 s aprovados,
   proporcionalmente menor em giro curto. */
function rouletteFinalMs(durationMs) {
  return Math.min(5500,
    Math.max(1500, rouletteDurationMs(durationMs) * 0.275));
}
/* [roulette-math:end] */
const ROULETTE_DEFAULT_REASON = "Melhor vendedor do ciclo";
const ROULETTE_COLORS = [
  ["#f6dd8a", "#c9a227"], ["#5b8cff", "#1d4396"], ["#3ddc97", "#0e7a4d"],
  ["#ff7a93", "#b3123f"], ["#c39bff", "#6d28b8"], ["#5ee7ff", "#0e7490"],
  ["#ffb35c", "#b45309"], ["#ff8ae2", "#a21caf"],
];
let rouletteManager = null;   /* estado do gestor (com prêmios secretos) */
let roulettePublic = null;    /* estado público da TV (sem segredos) */
let rouletteDraft = null;     /* edição do gestor, sobrevive a re-render */
let rouletteSpin = null;      /* giro atual sincronizado */
let rouletteOffset = 0;       /* serverNow - Date.now() */
let rouletteRaf = 0;
let roulettePollTimer = null;
let rouletteFrameStats = null; /* custo por quadro do giro (diagnóstico) */
let rouletteHoldUntil = 0;    /* TV segura a tela da roleta até aqui (giro) */
let rouletteManagerActiveUntil = 0; /* gestor usando a roleta até aqui (servidor) */
let rouletteFx = { spinId: "", beeped: {}, vinheta: false, fanfare: false,
  confetti: false, lastClickAt: 0, lastSlice: -1, lastDrumAt: 0 };
const rouletteNow = () => Date.now() + rouletteOffset;
function rouletteSliceCount() {
  if (rouletteSpin) return rouletteSpin.sliceCount;
  if (rouletteDraft) return rouletteDraft.prizes.length;
  if (rouletteManager) return rouletteManager.sliceCount;
  if (roulettePublic) return roulettePublic.sliceCount;
  return 8;
}
function rouletteSpinnerName() {
  if (rouletteSpin && rouletteSpin.spinnerName) return rouletteSpin.spinnerName;
  if (rouletteDraft && rouletteDraft.spinnerName) return rouletteDraft.spinnerName;
  if (rouletteManager && rouletteManager.spinnerName) return rouletteManager.spinnerName;
  if (roulettePublic && roulettePublic.spinnerName) return roulettePublic.spinnerName;
  return "";
}
function rouletteReason() {
  if (rouletteSpin && rouletteSpin.reason) return rouletteSpin.reason;
  if (rouletteDraft && rouletteDraft.reason) return rouletteDraft.reason;
  if (rouletteManager && rouletteManager.reason) return rouletteManager.reason;
  if (roulettePublic && roulettePublic.reason) return roulettePublic.reason;
  return ROULETTE_DEFAULT_REASON;
}
function rouletteActive() {
  return !!(rouletteSpin && rouletteNow() < rouletteSpin.revealAt + 12000);
}
function rouletteSpinning() {
  return !!(rouletteSpin && rouletteNow() < rouletteSpin.revealAt);
}
function applyRouletteState(data, manager) {
  if (!data) return;
  if (Number.isFinite(data.serverNow)) rouletteOffset = data.serverNow - Date.now();
  if (Number.isFinite(data.managerActiveUntil))
    rouletteManagerActiveUntil = data.managerActiveUntil;
  if (manager) {
    rouletteManager = data;
    if (!rouletteDraft) {
      rouletteDraft = { prizes: (data.prizes || []).slice(),
        spinnerName: data.spinnerName || "", reason: data.reason || "",
        durationSec: Math.round(rouletteDurationMs(data) / 1000) };
    }
  } else roulettePublic = data;
  const spin = data.spin || null;
  if (spin && (!rouletteSpin || rouletteSpin.id !== spin.id)) {
    rouletteSpin = spin;
    rouletteFx = { spinId: spin.id, beeped: {}, vinheta: false,
      fanfare: false, confetti: false, lastClickAt: 0, lastSlice: -1,
      lastDrumAt: 0 };
    rouletteHoldUntil = spin.revealAt + 12000;
    /* Confete/fogos de venda ou da revelação anterior não disputam
       a tela com a contagem e o giro (vídeo do Flavio, 2026-12-30:
       festa caindo por cima do disco girando na TV). */
    if (stopActiveCelebrationFx) stopActiveCelebrationFx();
    rouletteFrameStats = { frames: 0, longFrames: 0, maxGapMs: 0, lastAt: 0 };
    window.rouletteFrameStats = rouletteFrameStats;
    if (tvMode && rouletteNow() < rouletteHoldUntil) tvShowRoulette();
  } else if (spin && rouletteSpin && spin.id === rouletteSpin.id) {
    /* Mesma rodada: só completa o prêmio quando a revelação chega. */
    if (spin.prize) rouletteSpin.prize = spin.prize;
  }
  /* Gestor usando a roleta no notebook: a TV pula p/ a tela da
     roleta e segura nela; quando ele para, o prazo zera e o
     rodízio volta sozinho (tvArmRotation recalcula). */
  if (tvMode && rouletteManagerActiveUntil > rouletteNow()) tvShowRoulette();
  else if (tvMode && TV_SLIDES[tvSlide].id === "roleta") tvArmRotation();
  startRouletteAnimator();
  syncRouletteDom();
}
/* ---------- Presença do gestor (segura a TV na roleta) ----------
   Flavio, 2026-12-29: na vez da Roleta ao vivo ela fica mais tempo
   na TV; enquanto ele usa a roleta no notebook (aba Premiação
   aberta, mexendo/editando, contagem, giro e revelação), a TV não
   volta ao rodízio. Parou de usar (saiu da aba ou ~3 min sem
   mexer), a TV volta sozinha ao rodízio normal. O sinal de vida
   vai a cada 10 s só com atividade recente; sem sinal, a presença
   expira no servidor e nada fica travado p/ sempre. */
const ROULETTE_IDLE_MS = 180000;
const ROULETTE_PRESENCE_PING_MS = 10000;
let roulettePresenceTimer = null;
let roulettePresenceSent = false;
let roulettePresenceTabOpen = false;
let rouletteLastActivityAt = 0;
function rouletteManagerUsing() {
  return !!(S.user && isGestor() && S.tab === "premiacao" && !tvMode);
}
function sendRoulettePresence(active) {
  if (!S.user || !isGestor()) return;
  post("/api/roulette/presence", { active, tab: CRM_TAB_ID })
    .catch(() => { /* sem rede: o próximo sinal tenta; presença expira sozinha */ });
}
function noteRouletteActivity() {
  if (!rouletteManagerUsing()) return;
  rouletteLastActivityAt = Date.now();
  if (!roulettePresenceSent) {
    roulettePresenceSent = true;
    sendRoulettePresence(true);
  }
  if (!roulettePresenceTimer) {
    roulettePresenceTimer = setInterval(() => {
      if (!rouletteManagerUsing()) return;
      if (Date.now() - rouletteLastActivityAt > ROULETTE_IDLE_MS) {
        if (roulettePresenceSent) {
          roulettePresenceSent = false;
          sendRoulettePresence(false); /* inatividade: TV volta ao rodízio */
        }
        return;
      }
      roulettePresenceSent = true;
      sendRoulettePresence(true);
    }, ROULETTE_PRESENCE_PING_MS);
  }
}
function stopRoulettePresence(notify) {
  if (roulettePresenceTimer) {
    clearInterval(roulettePresenceTimer);
    roulettePresenceTimer = null;
  }
  roulettePresenceTabOpen = false;
  if (notify && roulettePresenceSent) sendRoulettePresence(false);
  roulettePresenceSent = false;
}
function syncRoulettePresence() {
  const using = rouletteManagerUsing();
  if (using && !roulettePresenceTabOpen) {
    roulettePresenceTabOpen = true;
    noteRouletteActivity(); /* abrir a aba já é começar a usar */
  } else if (!using && roulettePresenceTabOpen) {
    stopRoulettePresence(true); /* saiu da aba: TV volta ao rodízio */
  }
}
["pointerdown", "keydown", "input", "wheel", "touchstart"].forEach((ev) =>
  document.addEventListener(ev, noteRouletteActivity, { passive: true }));
window.addEventListener("pagehide", () => {
  if (!roulettePresenceSent || !S.user || !isGestor()) return;
  roulettePresenceSent = false;
  try {
    navigator.sendBeacon("/api/roulette/presence",
      new Blob([JSON.stringify({ active: false, tab: CRM_TAB_ID })],
        { type: "application/json" }));
  } catch (e) { /* presença expira sozinha no servidor */ }
});
window.addEventListener("pageshow", syncRoulettePresence);
let rouletteManagerLoading = false;
function ensureRouletteManager() {
  if (!isGestor() || rouletteManager || rouletteManagerLoading) return;
  rouletteManagerLoading = true;
  const generation = sessionGeneration;
  api("/api/roulette").then((data) => {
    if (generation !== sessionGeneration || !S.user) return;
    applyRouletteState(data, true);
    if (S.tab === "premiacao") renderApp();
  }).catch(() => { /* aba segue com os destaques; roleta tenta de novo ao reabrir */ })
    .finally(() => { rouletteManagerLoading = false; });
}
function fetchRoulettePublic() {
  if (!S.user) return Promise.resolve();
  /* Fluidez na TV (Flavio, 2026-12-30: "a roleta não está fluida"):
     durante contagem e giro a TV já tem tudo p/ animar; buscar de
     1,5 em 1,5 s só disputava CPU com o disco girando e engasgava.
     A busca volta perto da revelação, p/ o prêmio chegar a tempo. */
  if (rouletteSpin && rouletteNow() < rouletteSpin.revealAt - 2500)
    return Promise.resolve();
  const generation = sessionGeneration;
  return api("/api/roulette/tv").then((data) => {
    if (generation !== sessionGeneration || !S.user) return;
    const before = roulettePublic
      ? roulettePublic.sliceCount + "|" + roulettePublic.spinnerName
        + "|" + (roulettePublic.reason || "") : "";
    applyRouletteState(data, false);
    const after = data.sliceCount + "|" + data.spinnerName
      + "|" + (data.reason || "");
    if (tvMode && TV_SLIDES[tvSlide].id === "roleta" && before !== after
      && !rouletteSpinning()) renderTvSlide();
  }).catch(() => { /* sem rede por um instante: próximo ciclo tenta */ });
}
/* ---------- Som da festa (sintetizado, sem arquivo) ---------- */
let rouletteAudioCtx = null;
let rouletteHum = null;
let rouletteCrowd = null;
function rouletteAudio() {
  if (!celebrationSoundOn()) return null;
  try {
    if (!rouletteAudioCtx) {
      const AC = window.AudioContext || window.webkitAudioContext;
      if (!AC) return null;
      rouletteAudioCtx = new AC();
    }
    if (rouletteAudioCtx.state === "suspended") rouletteAudioCtx.resume();
    return rouletteAudioCtx;
  } catch (e) { return null; }
}
function rouletteTone(freq, at, dur, type, vol) {
  const ctx = rouletteAudio();
  if (!ctx) return;
  try {
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = type || "sine";
    osc.frequency.setValueAtTime(freq, at);
    gain.gain.setValueAtTime(0.0001, at);
    gain.gain.exponentialRampToValueAtTime(vol || 0.16, at + 0.02);
    gain.gain.exponentialRampToValueAtTime(0.0001, at + dur);
    osc.connect(gain); gain.connect(ctx.destination);
    osc.start(at); osc.stop(at + dur + 0.05);
  } catch (e) { /* sem áudio: festa segue visual */ }
}
let rouletteNoiseBuffer = null;
function rouletteNoise(at, dur, vol, filterFreq) {
  const ctx = rouletteAudio();
  if (!ctx) return;
  try {
    /* Ruído reaproveitado: criar e preencher um buffer novo a cada
       clique do giro (dezenas por segundo) pesava na TV modesta. */
    if (!rouletteNoiseBuffer
        || rouletteNoiseBuffer.sampleRate !== ctx.sampleRate) {
      rouletteNoiseBuffer = ctx.createBuffer(1, ctx.sampleRate, ctx.sampleRate);
      const data = rouletteNoiseBuffer.getChannelData(0);
      for (let i = 0; i < data.length; i++) data[i] = Math.random() * 2 - 1;
    }
    const src = ctx.createBufferSource();
    src.buffer = rouletteNoiseBuffer;
    const filter = ctx.createBiquadFilter();
    filter.type = "bandpass";
    filter.frequency.value = filterFreq || 1800;
    filter.Q.value = 0.7;
    const gain = ctx.createGain();
    gain.gain.setValueAtTime(vol || 0.12, at);
    gain.gain.exponentialRampToValueAtTime(0.0001, at + dur);
    src.connect(filter); filter.connect(gain); gain.connect(ctx.destination);
    src.start(at, Math.random() * 0.4, dur + 0.05);
  } catch (e) { /* idem */ }
}
function rouletteVinheta() {
  const ctx = rouletteAudio();
  if (!ctx) return;
  const t = ctx.currentTime + 0.02;
  [523.25, 659.25, 783.99, 1046.5].forEach((f, i) =>
    rouletteTone(f, t + i * 0.13, 0.34, "triangle", 0.15));
  rouletteNoise(t + 0.5, 0.35, 0.05, 5200);
}
function rouletteFanfare() {
  const ctx = rouletteAudio();
  if (!ctx) return;
  const t = ctx.currentTime + 0.02;
  [523.25, 523.25, 523.25, 659.25, 783.99, 1046.5].forEach((f, i) =>
    rouletteTone(f, t + i * 0.16, i === 5 ? 0.9 : 0.22, "sawtooth", 0.07));
  [261.63, 329.63, 392, 523.25].forEach((f) =>
    rouletteTone(f, t + 0.82, 0.95, "triangle", 0.11));
  for (let i = 0; i < 26; i++) {
    rouletteNoise(t + Math.random() * 1.5, 0.09, 0.09, 1400 + Math.random() * 1600);
  }
  rouletteNoise(t, 0.5, 0.16, 4200); /* prato */
}
function rouletteHumStart() {
  const ctx = rouletteAudio();
  if (!ctx || rouletteHum) return;
  try {
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = "sawtooth";
    osc.frequency.value = 90;
    gain.gain.value = 0.0001;
    const filter = ctx.createBiquadFilter();
    filter.type = "lowpass"; filter.frequency.value = 420;
    osc.connect(filter); filter.connect(gain); gain.connect(ctx.destination);
    osc.start();
    rouletteHum = { osc, gain };
  } catch (e) { rouletteHum = null; }
}
function rouletteHumUpdate(speedDegPerSec) {
  if (!rouletteHum || !rouletteAudioCtx) return;
  const t = rouletteAudioCtx.currentTime;
  const level = Math.min(0.05, Math.max(0.004, speedDegPerSec / 22000));
  rouletteHum.gain.gain.setTargetAtTime(level, t, 0.08);
  rouletteHum.osc.frequency.setTargetAtTime(
    55 + Math.min(160, speedDegPerSec / 6), t, 0.08);
}
function rouletteHumStop() {
  if (!rouletteHum) return;
  try {
    const t = rouletteAudioCtx.currentTime;
    rouletteHum.gain.gain.setTargetAtTime(0.0001, t, 0.05);
    rouletteHum.osc.stop(t + 0.3);
  } catch (e) { /* já parou */ }
  rouletteHum = null;
}
function rouletteCrowdStart() {
  const ctx = rouletteAudio();
  if (!ctx || rouletteCrowd) return;
  try {
    const len = ctx.sampleRate * 2;
    const buffer = ctx.createBuffer(1, len, ctx.sampleRate);
    const data = buffer.getChannelData(0);
    let last = 0;
    for (let i = 0; i < len; i++) {
      last = last * 0.94 + (Math.random() * 2 - 1) * 0.06;
      data[i] = last * 3.2;
    }
    const src = ctx.createBufferSource();
    src.buffer = buffer; src.loop = true;
    const filter = ctx.createBiquadFilter();
    filter.type = "bandpass"; filter.frequency.value = 900; filter.Q.value = 0.45;
    const gain = ctx.createGain();
    gain.gain.value = 0.0001;
    src.connect(filter); filter.connect(gain); gain.connect(ctx.destination);
    src.start();
    rouletteCrowd = { src, gain };
  } catch (e) { rouletteCrowd = null; }
}
function rouletteCrowdUpdate(level) {
  if (!rouletteCrowd || !rouletteAudioCtx) return;
  rouletteCrowd.gain.gain.setTargetAtTime(
    Math.max(0.0001, Math.min(0.14, level)), rouletteAudioCtx.currentTime, 0.25);
}
function rouletteCrowdStop() {
  if (!rouletteCrowd) return;
  try {
    const t = rouletteAudioCtx.currentTime;
    rouletteCrowd.gain.gain.setTargetAtTime(0.0001, t, 0.12);
    rouletteCrowd.src.stop(t + 0.6);
  } catch (e) { /* já parou */ }
  rouletteCrowd = null;
}
function rouletteTestSound() {
  rouletteVinheta();
  const ctx = rouletteAudio();
  if (ctx) setTimeout(rouletteFanfare, 750);
}
/* ---------- Desenho da roleta ---------- */
function rouletteSlicePath(cx, cy, r, a0, a1) {
  const p = (a) => [cx + r * Math.sin(a), cy - r * Math.cos(a)];
  const [x0, y0] = p(a0);
  const [x1, y1] = p(a1);
  const large = (a1 - a0) > Math.PI ? 1 : 0;
  return `M ${cx} ${cy} L ${x0.toFixed(2)} ${y0.toFixed(2)} `
    + `A ${r} ${r} 0 ${large} 1 ${x1.toFixed(2)} ${y1.toFixed(2)} Z`;
}
function rouletteWheelSvg(sliceCount, uidPrefix, standalone) {
  const n = Math.max(4, Math.min(16, Number(sliceCount) || 8));
  const seg = (Math.PI * 2) / n;
  const cx = 200, cy = 200, r = 186;
  let defs = "";
  let slices = "";
  for (let i = 0; i < n; i++) {
    const [light, dark] = ROULETTE_COLORS[i % ROULETTE_COLORS.length];
    defs += `<radialGradient id="${uidPrefix}-g${i}" cx="50%" cy="50%" r="65%">`
      + `<stop offset="0%" stop-color="${light}"/>`
      + `<stop offset="62%" stop-color="${dark}"/>`
      + `<stop offset="100%" stop-color="#07122e" stop-opacity=".55"/></radialGradient>`;
    const mid = (i + 0.5) * seg;
    /* Nome de suspense em até duas linhas na parte larga da fatia
       (perto do aro), caixinha mais perto do centro: nome inteiro
       numa linha só perto do centro sobrepunha o vizinho (foto do
       Flavio, 2026-12-29). Fonte calculada pela largura da fatia;
       com muitas fatias o nome encurta p/ caber sem embaralhar. */
    const labelR = r * 0.71;
    const lx = cx + labelR * Math.sin(mid);
    const ly = cy - labelR * Math.cos(mid);
    const deg = (mid * 180) / Math.PI;
    const suspense = ROULETTE_SUSPENSE[i % ROULETTE_SUSPENSE.length];
    const words = suspense.split(" ");
    let lines;
    if (n >= 13) lines = [suspense === "O Que Será?" ? "Será?" : words[0]];
    else if (words.length > 2) lines = [words.slice(0, -1).join(" "), words[words.length - 1]];
    else lines = words;
    const longest = Math.max(...lines.map((line) => line.length));
    const sliceWidth = 2 * (labelR + 8) * Math.sin(seg / 2) * 0.94;
    const fontSize = Math.max(9, Math.min(15.5, sliceWidth / (longest * 0.6)));
    const giftScale = n >= 13 ? 0.82 : 1;
    const lineHeight = fontSize * 1.18;
    const firstLineY = lines.length > 1 ? -4 - lineHeight : -6;
    const textLines = lines.map((line, li) =>
      `<text y="${(firstLineY + li * lineHeight).toFixed(1)}" text-anchor="middle" `
      + `class="roulette-suspense" font-size="${fontSize.toFixed(1)}" `
      + `fill="#fff" font-weight="800" font-family="Arial,sans-serif" `
      + `style="paint-order:stroke;stroke:rgba(4,11,33,.72);stroke-width:3.4px">${esc(line)}</text>`).join("");
    slices += `<path class="roulette-slice" data-slice="${i}" `
      + `d="${rouletteSlicePath(cx, cy, r, i * seg, (i + 1) * seg)}" `
      + `fill="url(#${uidPrefix}-g${i})" stroke="rgba(255,233,168,.85)" stroke-width="2"/>`
      + `<g transform="translate(${lx.toFixed(1)} ${ly.toFixed(1)}) rotate(${deg.toFixed(1)})">`
      + textLines
      + `<g class="roulette-gift" transform="translate(0 24) scale(${giftScale})">`
      + `<rect x="-13" y="-4" width="26" height="20" rx="3" fill="rgba(7,18,46,.72)" stroke="#ffe9a8" stroke-width="1.6"/>`
      + `<rect x="-15" y="-11" width="30" height="8" rx="3" fill="rgba(7,18,46,.85)" stroke="#ffe9a8" stroke-width="1.6"/>`
      + `<rect x="-2.4" y="-11" width="4.8" height="27" fill="#f2cf5c"/>`
      + `<text y="4" text-anchor="middle" class="roulette-q" fill="#ffe9a8" `
      + `font-size="15" font-weight="900" font-family="Arial,sans-serif">?</text></g></g>`;
  }
  let pins = "";
  for (let i = 0; i < n; i++) {
    const a = i * seg;
    pins += `<circle cx="${(cx + (r - 4) * Math.sin(a)).toFixed(1)}" `
      + `cy="${(cy - (r - 4) * Math.cos(a)).toFixed(1)}" r="4.4" `
      + `fill="#ffe9a8" stroke="#8a6d1c" stroke-width="1.4"/>`;
  }
  return `<svg class="roulette-svg" viewBox="0 0 400 400" aria-hidden="true"`
    + (standalone ? ` xmlns="http://www.w3.org/2000/svg" width="900" height="900"` : "") + `>`
    + `<defs>${defs}</defs>${slices}${pins}`
    + `<circle cx="200" cy="200" r="186" fill="none" stroke="rgba(255,255,255,.28)" stroke-width="10"/>`
    + `</svg>`;
}
/* Disco rasterizado p/ a TV (2ª rodada de fluidez, 2026-12-30):
   girar o SVG complexo (degradês + textos) fazia a smart TV
   repintar o disco inteiro a cada quadro. Na TV o disco vira uma
   imagem única (mesmo desenho, fatias/caixinhas/nomes legíveis) e
   só a imagem gira como textura; quando para, volta o SVG p/
   acender a fatia vencedora. Notebook segue com o SVG direto. */
const rouletteWheelImgCache = {};
function rouletteWheelImg(sliceCount) {
  const n = Math.max(4, Math.min(16, Number(sliceCount) || 8));
  if (!rouletteWheelImgCache[n]) {
    const svg = rouletteWheelSvg(n, "roulette", true);
    rouletteWheelImgCache[n] = `<img class="roulette-disc-img" alt="" `
      + `draggable="false" src="data:image/svg+xml;charset=utf-8,`
      + `${encodeURIComponent(svg)}">`;
  }
  return rouletteWheelImgCache[n];
}
let rouletteUidSeq = 0;
function rouletteStageHtml(opts) {
  const tv = !!(opts && opts.tv);
  const n = rouletteSliceCount();
  const name = rouletteSpinnerName();
  /* Id estável dos degradês: com id novo a cada render, o HTML da
     tela nunca era igual ao anterior e a TV reconstruía o disco
     inteiro (SVG + degradês) a cada atualização — engasgo certo.
     As cores por fatia são as mesmas, então o id fixo não muda o
     visual e a comparação de HTML passa a segurar o disco. */
  const uidPrefix = "roulette";
  const leds = Array.from({ length: 32 }, (_, i) => {
    const a = (i / 32) * Math.PI * 2;
    const x = 50 + 49.2 * Math.sin(a);
    const y = 50 - 49.2 * Math.cos(a);
    return `<span class="roulette-led led-${i % 4}" `
      + `style="left:${x.toFixed(2)}%;top:${y.toFixed(2)}%;animation-delay:${(i * 0.09).toFixed(2)}s"></span>`;
  }).join("");
  const particles = Array.from({ length: 14 }, (_, i) =>
    `<span class="roulette-particle" style="left:${(6 + (i * 67) % 88)}%;`
    + `animation-delay:${(i * 0.7).toFixed(1)}s;animation-duration:${(7 + (i % 5))}s"></span>`).join("");
  /* Brilhos da TV (2026-12-30, "ficou muito simples"): 10 pontos
     parados piscando só por opacidade em passos — vida visual sem
     camada grande animando nem confete durante o giro. */
  const sparkles = Array.from({ length: 10 }, (_, i) =>
    `<span class="roulette-sparkle" style="left:${(5 + (i * 89) % 90)}%;`
    + `top:${(7 + (i * 37) % 80)}%;animation-delay:${(i * 0.45).toFixed(2)}s"></span>`).join("");
  const weak = (navigator.hardwareConcurrency && navigator.hardwareConcurrency <= 2)
    || (navigator.deviceMemory && navigator.deviceMemory <= 2);
  return `<section class="roulette-stage${tv ? " roulette-tv" : ""}${weak ? " roulette-lite" : ""}" `
    + `data-roulette-root aria-label="Roleta de premiação — caixa misteriosa">
    <div class="roulette-beams" aria-hidden="true"><span></span><span></span><span></span><span></span></div>
    ${tv ? `<div class="roulette-sparkles" aria-hidden="true">${sparkles}</div>`
      : `<div class="roulette-particles" aria-hidden="true">${particles}</div>`}
    <header class="roulette-head">
      ${tv ? "" : brandLogoHtml("roulette-logo", { static: true })}
      <div class="roulette-title-wrap">
        <p class="roulette-kicker">🎁 Caixa misteriosa · premiação ao vivo</p>
        <h3>Roleta de Premiação</h3>
      </div>
      <div class="roulette-plaque">
        <span data-roulette-reason>🏆 ${esc(rouletteReason())}</span>
        <strong data-roulette-spinner>${esc(name || "Quem vai girar?")}</strong>
        <small data-roulette-goal${rouletteReason() === ROULETTE_DEFAULT_REASON ? "" : " hidden"}>Meta do ciclo · R$ 350 mil</small>
      </div>
    </header>
    <div class="roulette-wheel-zone">
      <div class="roulette-pointer" aria-hidden="true"><span></span></div>
      <div class="roulette-rim" aria-hidden="true"></div>
      <div class="roulette-leds" aria-hidden="true">${leds}</div>
      <div class="roulette-disc" data-roulette-disc data-disc-count="${n}">${tv ? rouletteWheelImg(n) : rouletteWheelSvg(n, uidPrefix)}</div>
      <div class="roulette-hub" aria-hidden="true"><strong>SS</strong><small>Capital Prime</small></div>
      <div class="roulette-countdown" data-roulette-countdown hidden aria-hidden="true"></div>
      <div class="roulette-box" data-roulette-box hidden aria-hidden="true">
        <div class="roulette-box-glow"></div>
        <div class="roulette-box-prize"><span data-roulette-box-prize-text></span></div>
        <div class="roulette-box-body"><span>?</span></div>
        <div class="roulette-box-lid"><span class="roulette-box-bow"><i></i></span></div>
      </div>
    </div>
    ${tv ? "" : `<button type="button" class="btn btn-gold roulette-stage-spin"
      data-action="roulette-spin" data-roulette-spin-btn>🎡 GIRAR ROLETA</button>`}
    <p class="roulette-status" data-roulette-status role="status">
      ${rouletteSpinning() ? "A roleta está girando…" : "Prêmios escondidos nas caixas misteriosas. Quem bate a meta gira!"}
    </p>
    <div class="roulette-reveal" data-roulette-reveal hidden role="alertdialog" aria-label="Prêmio revelado">
      <p class="roulette-reveal-kicker">🎉 Parabéns! Você conseguiu:</p>
      <strong data-roulette-prize></strong>
      <small data-roulette-reveal-name></small>
      ${tv ? "" : `<button type="button" class="btn btn-gold" data-action="roulette-spin">Girar novamente</button>`}
    </div>
  </section>`;
}
function rouletteEditorHtml() {
  if (!rouletteManager) {
    return `<section class="card roulette-editor">
      <p class="hint" role="status">Carregando os prêmios secretos da roleta…</p></section>`;
  }
  const draft = rouletteDraft || { prizes: [], spinnerName: "", reason: "", durationSec: 20 };
  const busy = rouletteSpinning();
  const sellers = (D() && D().sellers || []).filter((s) => s.active !== false);
  return `<section class="card roulette-editor" data-roulette-editor
      ${busy ? "hidden" : ""}>
    <h3>🎁 Prêmios secretos da caixa misteriosa <span class="badge badge-gold">Só gestores</span></h3>
    <p class="hint">A equipe não vê estes nomes: na roleta só aparecem caixinhas com “?”.
      O prêmio só sai quando a caixa abre, no fim do giro — aqui e ao vivo na TV da sala.</p>
    <label class="field"><span>Motivo da premiação (aparece na placa e na TV)</span>
      <input type="text" id="roulette-reason" list="roulette-reasons" maxlength="100"
        value="${esc(draft.reason || "")}" placeholder="Melhor vendedor do ciclo" ${busy ? "disabled" : ""}>
      <datalist id="roulette-reasons">
        <option value="Melhor vendedor do ciclo"></option>
        <option value="Melhor vendedor da semana"></option>
        <option value="Vendedor destaque"></option>
        <option value="Vendedor destaque — 4 cotas na semana"></option>
        <option value="R$ 1 milhão na semana"></option>
        <option value="Muita cota vendida na semana"></option>
      </datalist>
    </label>
    <label class="field"><span>Quem vai girar</span>
      <input type="text" id="roulette-spinner" list="roulette-sellers" maxlength="80"
        value="${esc(draft.spinnerName)}" placeholder="Nome de quem vai girar a roleta" ${busy ? "disabled" : ""}>
      <datalist id="roulette-sellers">${sellers.map((s) =>
        `<option value="${esc(s.name)}"></option>`).join("")}</datalist>
    </label>
    <label class="field"><span>Tempo de giro (segundos)</span>
      <input type="number" id="roulette-duration" min="5" max="60" step="1"
        inputmode="numeric" value="${esc(draft.durationSec == null ? 20 : draft.durationSec)}"
        aria-label="Tempo de giro da roleta em segundos" ${busy ? "disabled" : ""}>
      <small class="hint">De 5 a 60 segundos (padrão 20). Vale aqui no notebook e ao vivo na TV.</small>
    </label>
    <div class="roulette-prize-list">
      ${draft.prizes.map((prize, i) => `<div class="roulette-prize-row">
        <span class="roulette-prize-num">${i + 1}</span>
        <input type="text" data-roulette-prize="${i}" maxlength="80"
          value="${esc(prize)}" aria-label="Prêmio secreto ${i + 1}" ${busy ? "disabled" : ""}>
        <button type="button" class="btn btn-ghost btn-sm" data-action="roulette-remove-prize"
          data-index="${i}" ${busy || draft.prizes.length <= 4 ? "disabled" : ""}
          aria-label="Remover prêmio ${i + 1}">✕</button>
      </div>`).join("")}
    </div>
    <div class="roulette-editor-actions">
      <button type="button" class="btn btn-ghost btn-sm" data-action="roulette-add-prize"
        ${busy || draft.prizes.length >= 16 ? "disabled" : ""}>+ Fatia (${draft.prizes.length}/16)</button>
      <button type="button" class="btn btn-ghost btn-sm" data-action="roulette-save" ${busy ? "disabled" : ""}>Salvar prêmios</button>
      <button type="button" class="btn btn-ghost btn-sm" data-action="roulette-test-sound">🔊 Testar som da festa</button>
      <button type="button" class="btn btn-ghost btn-sm" data-action="roulette-toggle-sound"
        aria-pressed="${celebrationSoundOn()}">${celebrationSoundOn() ? "Som ligado" : "Som desligado"}</button>
      <button type="button" class="btn btn-gold roulette-spin-btn" data-action="roulette-spin"
        data-roulette-spin-btn ${busy ? "disabled" : ""}>🎡 GIRAR ROLETA</button>
    </div>
    <p class="hint">Ao girar aqui no notebook, a TV da sala pula sozinha para a tela
      “Roleta ao vivo” e mostra o mesmo giro, com contagem 3-2-1 e o mesmo prêmio.</p>
    ${rouletteHistoryHtml()}
  </section>`;
}
function rouletteHistoryHtml() {
  const rows = (rouletteManager && rouletteManager.history) || [];
  if (!rows.length) return "";
  return `<div class="roulette-history-head">
      <h4>Últimos giros</h4>
      <button type="button" class="btn btn-danger btn-sm"
        data-action="roulette-clear-history">Apagar histórico</button>
    </div>
    <div class="prem-rows">${rows.map((h) => `<div class="prem-row prem-row-history">
      <span class="prem-pos">🎁</span>
      <span class="prem-who"><strong>${esc(h.spinnerName || "Sem nome")}</strong>
        <small>${esc(h.reason || ROULETTE_DEFAULT_REASON)} · ${esc(new Date(h.startedAt).toLocaleString("pt-BR"))} · giro do gestor ${esc(h.byName || "")}</small></span>
      <strong class="prem-total">${h.prize ? esc(h.prize) : "Caixa fechada…"}</strong>
    </div>`).join("")}</div>`;
}
/* ---------- Animação sincronizada ---------- */
function roulettePhaseText(remainingMs, durationMs) {
  const duration = rouletteDurationMs(durationMs);
  if (remainingMs > duration * 0.75) return "Girando! A galera torcendo…";
  if (remainingMs > duration * 0.45)
    return "Segura a torcida: em qual caixa vai cair?";
  if (remainingMs > rouletteFinalMs(duration))
    return "Vai diminuindo… prêmio por prêmio…";
  if (remainingMs > 0) return "Reta final! Vai cair um ou vai cair outro…";
  return "Parou! A caixa misteriosa vai abrir…";
}
/* Fluidez na TV (Flavio, 2026-12-30): o quadro da animação roda
   ~60x/s. Antes ele fazia dezenas de consultas ao DOM e reescrevia
   textos/classes a cada quadro, mesmo sem nada mudar — numa smart
   TV modesta isso roubava o tempo do disco girando e engasgava.
   Agora os elementos ficam em cache (só reconsulta quando a tela
   troca) e cada quadro só mexe no ângulo do disco; texto, classe
   e visibilidade só são escritos quando o valor muda de verdade. */
let rouletteDomCache = null;
function rouletteDomRefs() {
  if (rouletteDomCache && rouletteDomCache.roots.length
      && rouletteDomCache.roots.every((r) => r.root.isConnected))
    return rouletteDomCache;
  const roots = $$("[data-roulette-root]").map((root) => ({
    root,
    disc: $("[data-roulette-disc]", root),
    spinner: $("[data-roulette-spinner]", root),
    reason: $("[data-roulette-reason]", root),
    goal: $("[data-roulette-goal]", root),
    countdown: $("[data-roulette-countdown]", root),
    status: $("[data-roulette-status]", root),
    box: $("[data-roulette-box]", root),
    boxPrizeText: $("[data-roulette-box-prize-text]", root),
    reveal: $("[data-roulette-reveal]", root),
    prize: $("[data-roulette-prize]", root),
    revealName: $("[data-roulette-reveal-name]", root),
    slices: $$(".roulette-slice", root),
    tv: root.classList.contains("roulette-tv"),
    raster: !!$(".roulette-disc-img", root),
    discCount: Number(($("[data-roulette-disc]", root) || {}).dataset
      && $("[data-roulette-disc]", root).dataset.discCount) || 0,
    state: "", angle: null,
  }));
  rouletteDomCache = { roots, editor: $("[data-roulette-editor]"),
    buttons: $$("[data-roulette-spin-btn]"), btnKey: "" };
  return rouletteDomCache;
}
function rouletteSetText(el, text) {
  if (el && el.textContent !== text) el.textContent = text;
}
function rouletteSetHidden(el, hidden) {
  if (el && el.hidden !== hidden) el.hidden = hidden;
}
function syncRouletteDom() {
  const cache = rouletteDomRefs();
  if (!cache.roots.length) return;
  const spin = rouletteSpin;
  const now = rouletteNow();
  rouletteSetHidden(cache.editor, rouletteSpinning());
  if (!spin) {
    cache.roots.forEach((refs) => {
      if (refs.state !== "idle") {
        refs.state = "idle";
        refs.root.classList.remove("is-countdown", "is-spinning",
          "is-final", "is-stopped", "is-revealed");
        refs.slices.forEach((slice) =>
          slice.classList.remove("is-winner", "is-dim"));
        rouletteSetHidden(refs.box, true);
        rouletteSetHidden(refs.reveal, true);
      }
      if (refs.disc && refs.tv && !refs.raster) {
        refs.disc.innerHTML = rouletteWheelImg(rouletteSliceCount());
        refs.slices = [];
        refs.raster = true;
        refs.discCount = rouletteSliceCount();
      }
      if (refs.disc && refs.angle !== 0) {
        refs.angle = 0;
        refs.disc.style.transform = "translateZ(0) rotate(0deg)";
      }
      const countdown = refs.countdown;
      if (countdown && (!countdown.hidden || countdown.textContent)) {
        if (countdown) { countdown.hidden = true; countdown.textContent = ""; }
      }
    });
    return;
  }
  const elapsed = now - spin.startedAt;
  const duration = rouletteDurationMs(spin);
  const angle = rouletteAngleAt(elapsed, spin.sliceCount,
    spin.prizeIndex, spin.landingOffset, duration);
  const settle = elapsed > duration
    ? Math.sin(Math.min(1, (elapsed - duration) / 900) * Math.PI)
      * 1.6 * Math.max(0, 1 - (elapsed - duration) / 900)
    : 0;
  const remaining = duration - elapsed;
  const revealed = now >= spin.revealAt;
  const state = elapsed < 0 ? "countdown"
    : remaining > rouletteFinalMs(duration) ? "spinning"
    : remaining > 0 ? "final"
    : revealed ? "revealed" : "stopped";
  const reason = spin.reason || ROULETTE_DEFAULT_REASON;
  cache.roots.forEach((refs) => {
    if (refs.disc) {
      /* Se a quantidade de fatias da tela difere do giro (config
         mudou), redesenha o disco uma vez p/ parar no lugar certo. */
      /* Na TV, contagem e giro giram a imagem rasterizada; ao
         parar, o SVG volta uma vez p/ acender a fatia vencedora. */
      const wantRaster = refs.tv && remaining > 0;
      if (refs.discCount !== spin.sliceCount || refs.raster !== wantRaster) {
        refs.disc.innerHTML = wantRaster
          ? rouletteWheelImg(spin.sliceCount)
          : rouletteWheelSvg(spin.sliceCount, "roulette" + (++rouletteUidSeq));
        refs.slices = $$(".roulette-slice", refs.root);
        refs.raster = wantRaster;
        refs.discCount = spin.sliceCount;
        refs.state = "";
      }
      const shown = angle + settle;
      if (refs.angle === null || Math.abs(shown - refs.angle) > 0.0005) {
        refs.angle = shown;
        refs.disc.style.transform =
          `translateZ(0) rotate(${shown.toFixed(3)}deg)`;
      }
    }
    if (spin.spinnerName) rouletteSetText(refs.spinner, spin.spinnerName);
    rouletteSetText(refs.reason, "🏆 " + reason);
    rouletteSetHidden(refs.goal, reason !== ROULETTE_DEFAULT_REASON);
    if (refs.state !== state) {
      refs.state = state;
      refs.root.classList.toggle("is-countdown", state === "countdown");
      refs.root.classList.toggle("is-spinning",
        state === "spinning" || state === "final");
      refs.root.classList.toggle("is-final", state === "final");
      refs.root.classList.toggle("is-stopped", state === "stopped");
      refs.root.classList.toggle("is-revealed", revealed);
      refs.slices.forEach((slice, i) => {
        slice.classList.toggle("is-winner",
          remaining <= 0 && i === spin.prizeIndex);
        slice.classList.toggle("is-dim",
          remaining <= 0 && i !== spin.prizeIndex);
      });
    }
    const countdown = refs.countdown;
    if (countdown) {
      if (elapsed < 0) {
        rouletteSetHidden(countdown, false);
        rouletteSetText(countdown,
          String(Math.min(3, Math.ceil(-elapsed / 1000))));
      } else if (!countdown.hidden || countdown.textContent) {
        /* Contagem só antes do giro: some de vez e limpa o número
           (bug do "1" gigante sobre a roleta girando, 2026-12-29). */
        countdown.hidden = true;
        countdown.textContent = "";
      }
    }
    rouletteSetText(refs.status, elapsed < 0
      ? "Preparem-se… a roleta vai girar ao vivo!"
      : revealed ? "Caixa aberta! 🎉" : roulettePhaseText(remaining, duration));
    rouletteSetHidden(refs.box, remaining > 0);
    if (refs.box && refs.box.classList.contains("is-open") !== revealed)
      refs.box.classList.toggle("is-open", revealed);
    /* Sem troféu (Flavio, 2026-12-29): quem pula de dentro da
       caixinha é a própria premiação, no cartão dourado. */
    const boxPrizeText = refs.boxPrizeText;
    if (boxPrizeText
        && boxPrizeText.textContent !== (revealed ? (spin.prize || "") : ""))
      boxPrizeText.textContent = revealed ? (spin.prize || "") : "";
    rouletteSetHidden(refs.reveal, !revealed);
    if (revealed) {
      rouletteSetText(refs.prize, spin.prize || "Abrindo a caixa…");
      rouletteSetText(refs.revealName, spin.spinnerName
        ? `Parabéns, ${spin.spinnerName}! ${reason}` : "");
    }
  });
  const remainSec = Math.max(0, Math.ceil(remaining / 1000));
  const btnLabel = elapsed < 0 ? "🎡 Preparando…"
    : remaining > 0
      ? `🎡 Girando… ${Math.floor(remainSec / 60)}:${String(remainSec % 60).padStart(2, "0")}`
    : !revealed ? "🎁 Abrindo a caixa…" : "🎡 GIRAR ROLETA";
  const btnKey = btnLabel + "|" + revealed;
  if (cache.btnKey !== btnKey) {
    cache.btnKey = btnKey;
    cache.buttons.forEach((btn) => {
      btn.disabled = !revealed;
      btn.textContent = btnLabel;
    });
  }
}
function rouletteSoundFrame(elapsed, remaining, angle) {
  const spin = rouletteSpin;
  if (!spin || !celebrationSoundOn()) return;
  const fx = rouletteFx;
  if (elapsed < 0) {
    if (!fx.vinheta) { fx.vinheta = true; rouletteVinheta(); }
    const n = Math.min(3, Math.ceil(-elapsed / 1000));
    if (!fx.beeped[n]) {
      fx.beeped[n] = true;
      const ctx = rouletteAudio();
      if (ctx) rouletteTone(660, ctx.currentTime + 0.01, 0.16, "square", 0.08);
    }
    return;
  }
  if (!fx.beeped.go) {
    fx.beeped.go = true;
    if (elapsed < 1200) {
      const ctx = rouletteAudio();
      if (ctx) rouletteTone(990, ctx.currentTime + 0.01, 0.3, "square", 0.09);
    }
    rouletteHumStart();
  }
  if (remaining > 0) {
    const duration = rouletteDurationMs(spin);
    const finalMs = rouletteFinalMs(duration);
    const p = Math.min(1, elapsed / duration);
    const finalAngle = rouletteFinalAngle(spin.sliceCount,
      spin.prizeIndex, spin.landingOffset, duration);
    const speed = finalAngle * 2.6 * Math.pow(1 - p, 1.6)
      / (duration / 1000);
    const nowMs = performance.now();
    /* Zumbido/torcida atualizam ~10x/s, não a cada quadro: o ouvido
       não percebe e a TV agradece (fluidez, 2026-12-30). */
    if (nowMs - (fx.lastHumAt || 0) > 90) {
      fx.lastHumAt = nowMs;
      rouletteHumUpdate(speed);
      if (remaining <= finalMs)
        rouletteCrowdUpdate(0.03 + (1 - remaining / finalMs) * 0.09);
    }
    const seg = 360 / spin.sliceCount;
    const slice = Math.floor(angle / seg);
    if (slice !== fx.lastSlice && nowMs - fx.lastClickAt > 70) {
      fx.lastSlice = slice;
      fx.lastClickAt = nowMs;
      const ctx = rouletteAudio();
      if (ctx) rouletteNoise(ctx.currentTime, 0.035,
        Math.min(0.14, 0.04 + speed / 9000), 2600);
    }
    if (remaining <= finalMs) {
      rouletteCrowdStart();
      const drumEvery = 90 + (remaining / finalMs) * 130;
      if (nowMs - fx.lastDrumAt > drumEvery) {
        fx.lastDrumAt = nowMs;
        const ctx = rouletteAudio();
        if (ctx) rouletteNoise(ctx.currentTime, 0.07, 0.13, 220);
      }
    }
  } else {
    rouletteHumStop();
    if (!fx.fanfare && rouletteNow() >= spin.revealAt) {
      fx.fanfare = true;
      rouletteCrowdStop();
      rouletteFanfare();
      if (!fx.confetti) {
        fx.confetti = true;
        if (tvMode) {
          /* TV: confete só depois que a caixa abre, curto e leve,
             sem travar o prêmio pulando de dentro. */
          const spinId = spin.id;
          setTimeout(() => {
            if (rouletteSpin && rouletteSpin.id === spinId
                && rouletteNow() >= rouletteSpin.revealAt)
              celebrate(true, { lite: true });
          }, 750);
        } else celebrate(true);
      }
      /* Prêmio ainda não chegou (TV): busca já p/ caixa não abrir vazia. */
      if (!spin.prize) fetchRoulettePublic();
      if (isGestor()) {
        rouletteManager = null;
        ensureRouletteManager();
      }
    }
  }
}
function startRouletteAnimator() {
  if (rouletteRaf) return;
  const frame = () => {
    rouletteRaf = 0;
    if (rouletteFrameStats) {
      const t = performance.now();
      if (rouletteFrameStats.lastAt) {
        const gap = t - rouletteFrameStats.lastAt;
        rouletteFrameStats.frames++;
        if (gap > 34) rouletteFrameStats.longFrames++;
        if (gap > rouletteFrameStats.maxGapMs)
          rouletteFrameStats.maxGapMs = Math.round(gap);
      }
      rouletteFrameStats.lastAt = t;
    }
    if (!rouletteSpin) return;
    const now = rouletteNow();
    const elapsed = now - rouletteSpin.startedAt;
    const duration = rouletteDurationMs(rouletteSpin);
    const remaining = duration - elapsed;
    const angle = rouletteAngleAt(elapsed, rouletteSpin.sliceCount,
      rouletteSpin.prizeIndex, rouletteSpin.landingOffset, duration);
    syncRouletteDom();
    rouletteSoundFrame(elapsed, remaining, angle);
    if (now < rouletteSpin.revealAt + 1500) {
      rouletteRaf = requestAnimationFrame(frame);
    } else {
      syncRouletteDom();
      if (tvMode) tvArmRotation();
    }
  };
  rouletteRaf = requestAnimationFrame(frame);
}
function tvShowRoulette() {
  if (!tvMode) return;
  const idx = TV_SLIDES.findIndex((s) => s.id === "roleta");
  if (idx >= 0 && tvSlide !== idx) {
    tvSetSlide(idx);
    tvLastSlideHtml = null;
    renderTvSlide();
  }
  if (rouletteSpin) rouletteHoldUntil = rouletteSpin.revealAt + 12000;
  tvArmRotation();
}
function startRouletteTvPoll() {
  stopRouletteTvPoll();
  fetchRoulettePublic();
  roulettePollTimer = setInterval(fetchRoulettePublic, 1500);
}
function stopRouletteTvPoll() {
  if (roulettePollTimer) { clearInterval(roulettePollTimer); roulettePollTimer = null; }
}
async function rouletteSaveConfig() {
  const draft = rouletteDraft || { prizes: [], spinnerName: "", reason: "", durationSec: 20 };
  const prizes = draft.prizes.map((x) => String(x || "").trim());
  if (prizes.length < 4 || prizes.length > 16 || prizes.some((x) => !x)) {
    toast("A roleta precisa de 4 a 16 prêmios secretos, todos preenchidos.", true);
    return false;
  }
  const durationSec = Number(draft.durationSec == null ? 20 : draft.durationSec);
  if (!Number.isFinite(durationSec) || durationSec < 5 || durationSec > 60) {
    toast("O tempo de giro da roleta precisa ficar entre 5 e 60 segundos.", true);
    return false;
  }
  const data = await put("/api/roulette/config",
    { prizes, spinnerName: String(draft.spinnerName || "").trim(),
      reason: String(draft.reason || "").trim(),
      durationSec: Math.round(durationSec) });
  rouletteDraft = { prizes: data.prizes.slice(), spinnerName: data.spinnerName || "",
    reason: data.reason || "",
    durationSec: Math.round(rouletteDurationMs(data) / 1000) };
  applyRouletteState(data, true);
  return true;
}
async function rouletteSpinNow() {
  if (!isGestor() || rouletteSpinning()) return;
  rouletteAudio(); /* clique destrava o som da festa */
  unlockCelebrationSound();
  if (!(await rouletteSaveConfig())) return;
  const data = await post("/api/roulette/spin",
    { spinnerName: String((rouletteDraft && rouletteDraft.spinnerName) || "").trim(),
      reason: String((rouletteDraft && rouletteDraft.reason) || "").trim() });
  applyRouletteState(data, true);
  renderApp();
  startRouletteAnimator();
  toast("Roleta girando ao vivo — a TV da sala já pulou para a tela da roleta! 🎡");
}
/* Apagar o histórico de giros (Flavio, 2026-12-29): só a lista
 * "Últimos giros" some — prêmios, motivo, quem gira e um giro em
 * andamento ficam como estão; novos giros registram normalmente. */
function rouletteClearHistory() {
  if (!isGestor()) return;
  const rows = (rouletteManager && rouletteManager.history) || [];
  if (!rows.length) return;
  confirmModal("Apagar histórico de giros",
    `Apagar todos os ${rows.length} giro(s) registrados no histórico da roleta? `
    + "Isso apaga só a lista de últimos giros — os prêmios secretos, o motivo e quem vai girar continuam como estão. Essa ação não tem volta.",
    "Apagar histórico", async () => {
      const data = await del("/api/roulette/history");
      applyRouletteState(data, true);
      renderApp();
      toast("Histórico de giros apagado. Os próximos giros registram do zero. 🎁");
    }, { destructive: true });
}


/* ============================================================
   MODO TV — sala de reunião
   Tela cheia sem menu/barra, letras gigantes, alternando a cada
   15 s: Dashboard do Ciclo → Top 3 do Ciclo → Corrida da Meta
   → Ranking de Publicações do ciclo → Roleta ao vivo (esta fica
   60 s na vez dela). Enquanto o gestor usa a roleta na aba
   Premiação do notebook, a TV pula sozinha para a tela da roleta
   e segura nela; quando ele para (sai da aba ou fica sem mexer),
   o rodízio normal volta sozinho.
   Overlay fora do #app: a comemoração ao vivo (z-index maior)
   estoura por cima, com som se o aparelho já desbloqueou áudio.
   Dados atualizam sozinhos (festa ao vivo + recarga a cada 60 s
   com keepalive de sessão); Esc, botão Sair ou sair da tela
   cheia encerram. Sem dado de cliente: só resultado da equipe.
   ============================================================ */
/* [tv-mode:start] */
const TV_SLIDES = [
  { id: "dashboard", label: "Dashboard do Ciclo" },
  { id: "top3", label: "Top 3 do Ciclo" },
  { id: "corrida", label: "Corrida da Meta" },
  { id: "publicacoes", label: "Ranking de Publicações" },
  { id: "roleta", label: "Roleta ao vivo" }
];
const TV_ROTATE_MS = 15000;
/* Na vez da Roleta ao vivo ela fica bem mais tempo que as outras
   telas (Flavio, 2026-12-29): tempo generoso p/ a cerimônia. E
   enquanto o gestor usa a roleta no notebook, a TV segura nela
   até ele parar (presença) — sem interromper contagem, giro nem
   revelação (hold do giro). */
const TV_ROULETTE_ROTATE_MS = 60000;
const TV_REFRESH_MS = 60000;
function tvNextSlideIndex(current, total) {
  const n = Number(total) || 0;
  if (n <= 0) return 0;
  return ((Number(current) || 0) + 1) % n;
}
function tvSlideDurationMs(id) {
  return id === "roleta" ? TV_ROULETTE_ROTATE_MS : TV_ROTATE_MS;
}
function tvRouletteHoldRemainingMs(now, spinHoldUntil, managerActiveUntil) {
  return Math.max(0,
    Math.max(Number(spinHoldUntil) || 0, Number(managerActiveUntil) || 0)
    - (Number(now) || 0));
}
/* [tv-mode:end] */
let tvMode = false;
let tvSlide = 0;
let tvSlideDeadline = 0; /* quando a tela atual vence no rodízio */
function tvSetSlide(idx) {
  tvSlide = idx;
  tvSlideDeadline = Date.now() + tvSlideDurationMs(TV_SLIDES[tvSlide].id);
}
let tvRotateTimer = null;
let tvRefreshTimer = null;
let tvClockTimer = null;
let tvWakeLock = null;
let tvWakeLockPending = false;
let tvEntering = false; /* trava contra duplo clique enquanto entra */
let tvFullscreen = false;
let tvReturnFocus = null;

function tvSlideHtml() {
  const id = TV_SLIDES[tvSlide].id;
  if (id === "top3") return top3PosterHtml({ tv: true });
  if (id === "corrida") return corridaMetaHtml({ tv: true });
  if (id === "publicacoes") return tvPublicationsHtml();
  if (id === "roleta") return rouletteStageHtml({ tv: true });
  return cineDashboardHtml({ tv: true });
}
function tvClockText() {
  return new Date().toLocaleTimeString("pt-BR",
    { hour: "2-digit", minute: "2-digit", timeZone: "America/Sao_Paulo" });
}
/* Data completa ao lado da hora no topo da TV (pedido do Flavio,
   2026-12-15): dia/mês/ano, ex. 15/12/2026, no fuso de São Paulo. */
function tvDateText() {
  const iso = todaySP();
  return iso.slice(8, 10) + "/" + iso.slice(5, 7) + "/" + iso.slice(0, 4);
}
let tvLastSlideHtml = null;
function renderTvSlide() {
  const rootEl = document.querySelector(".tv-mode");
  if (!rootEl) return;
  /* Classe da tela atual: no Ranking de Publicações a logo do topo
     sai (o nome já está no título da tela — pedido do Flavio
     2026-12-29, foto do notebook com cabeçalho sobreposto). */
  rootEl.className = `tv-mode tv-slide-${TV_SLIDES[tvSlide].id}`;
  const stage = rootEl.querySelector(".tv-stage");
  if (stage) {
    const html = tvSlideHtml();
    if (html !== tvLastSlideHtml) { stage.innerHTML = html; tvLastSlideHtml = html; }
    stage.setAttribute("aria-label", TV_SLIDES[tvSlide].label);
  }
  $$(".tv-dot", rootEl).forEach((dot, i) => {
    dot.classList.toggle("active", i === tvSlide);
    dot.setAttribute("aria-current", i === tvSlide ? "true" : "false");
  });
  const clock = rootEl.querySelector(".tv-clock");
  if (clock) clock.textContent = tvClockText();
  const date = rootEl.querySelector(".tv-date");
  if (date) date.textContent = tvDateText();
  const month = rootEl.querySelector(".tv-month");
  if (month) month.textContent = monthLabel(S.month);
  syncRouletteDom();
}
function tvRouletteHoldMs() {
  return tvRouletteHoldRemainingMs(rouletteNow(),
    rouletteHoldUntil, rouletteManagerActiveUntil);
}
function tvAdvance(step) {
  /* Roleta em uso (gestor no notebook) ou giro ao vivo: a TV não
     sai da tela da roleta até ele parar / a caixa abrir. */
  if (TV_SLIDES[tvSlide].id === "roleta" && tvRouletteHoldMs() > 0) {
    tvArmRotation(); return;
  }
  tvSetSlide(step < 0
    ? (tvSlide - 1 + TV_SLIDES.length) % TV_SLIDES.length
    : tvNextSlideIndex(tvSlide, TV_SLIDES.length));
  renderTvSlide();
  tvArmRotation();
}
function tvArmRotation() {
  if (tvRotateTimer) clearTimeout(tvRotateTimer);
  if (!tvMode) return;
  const slideMs = tvSlideDeadline - Date.now();
  const holdMs = TV_SLIDES[tvSlide].id === "roleta" ? tvRouletteHoldMs() : 0;
  /* A tela vence no maior dos dois prazos: o tempo dela no rodízio
     (roleta = 60 s) ou a segura da cerimônia (gestor usando /
     giro + revelação). Teto de 30 s p/ reconferir: se o gestor
     parar antes, a consulta da TV recalcula e o rodízio volta. */
  const delay = Math.min(30000, Math.max(400, slideMs, holdMs + 400));
  tvRotateTimer = setTimeout(() => {
    /* Festa na tela: segura o slide até a comemoração fechar. */
    if (document.querySelector(".celebration-overlay")) { tvArmRotation(); return; }
    if (TV_SLIDES[tvSlide].id === "roleta" && tvRouletteHoldMs() > 0) {
      tvArmRotation(); return;
    }
    if (Date.now() < tvSlideDeadline) { tvArmRotation(); return; }
    tvAdvance(1);
  }, delay);
}
async function tvRefreshData() {
  if (!tvMode || !S.user) return;
  /* Cerimônia da roleta no ar: a recarga pesada de dados espera o
     próximo ciclo — cair no meio do giro engasgava a TV. */
  if (rouletteActive()) return;
  const generation = sessionGeneration;
  const userId = S.user.id;
  const previousMonth = S.month;
  try {
    await post("/api/tv/keepalive", {}); /* sessão viva enquanto a TV está ligada */
    if (!tvMode || generation !== sessionGeneration
      || !S.user || S.user.id !== userId) return;
    const current = todaySP().slice(0, 7);
    if (S.month !== current) S.month = current; /* virou o mês: TV acompanha */
    await loadState();
    if (!tvMode || generation !== sessionGeneration
      || !S.user || S.user.id !== userId || !S.data) return;
    renderTvSlide();
  } catch (e) {
    if (generation === sessionGeneration && S.user && S.user.id === userId)
      S.month = previousMonth; /* falha não dessincroniza mês x dados na tela */
    if (e && e.status === 401) { endLocalSession(); }
    /* sem rede por um instante: mantém o último slide e tenta no próximo ciclo */
  }
}
async function tvRequestWakeLock() {
  if (!navigator.wakeLock || tvWakeLock || tvWakeLockPending) return;
  tvWakeLockPending = true;
  try {
    const lock = await navigator.wakeLock.request("screen");
    if (!tvMode) { /* saiu da TV enquanto pedia: libera na hora */
      try { lock.release(); } catch (e) { /* já liberou */ }
      return;
    }
    tvWakeLock = lock;
    /* O navegador pode liberar sozinho (aba oculta, bateria...):
       limpa a referência p/ o próximo visibilitychange readquirir. */
    if (lock && typeof lock.addEventListener === "function")
      lock.addEventListener("release", () => { if (tvWakeLock === lock) tvWakeLock = null; });
  } catch (e) { /* TV/navegador sem wake lock: segue sem */ }
  finally { tvWakeLockPending = false; }
}
function tvReleaseWakeLock() {
  if (tvWakeLock) {
    try { tvWakeLock.release(); } catch (e) { /* já liberou */ }
    tvWakeLock = null;
  }
}
function onTvKeydown(e) {
  if (!tvMode) return;
  if (document.querySelector(".celebration-overlay")) return; /* Esc fecha a festa primeiro */
  if (e.key === "Tab") {
    /* Foco preso nos controles da TV (M10): Tab não passeia
     * invisível pelo CRM atrás do overlay. */
    const overlay = document.querySelector(".tv-mode");
    const items = overlay ? $$("button:not([disabled])", overlay) : [];
    if (!items.length) { e.preventDefault(); return; }
    const first = items[0], last = items[items.length - 1];
    if (e.shiftKey && (document.activeElement === first || !overlay.contains(document.activeElement))) {
      e.preventDefault(); last.focus({ preventScroll: true });
    } else if (!e.shiftKey && (document.activeElement === last || !overlay.contains(document.activeElement))) {
      e.preventDefault(); first.focus({ preventScroll: true });
    }
    return;
  }
  if (e.key === "Escape") { e.preventDefault(); exitTvMode(); }
  else if (e.key === "ArrowRight") { e.preventDefault(); tvAdvance(1); }
  else if (e.key === "ArrowLeft") { e.preventDefault(); tvAdvance(-1); }
}
function onTvFullscreenChange() {
  /* Esc na tela cheia do navegador: sai do Modo TV junto. */
  if (tvMode && tvFullscreen && !document.fullscreenElement) exitTvMode();
}
function onTvVisibility() {
  if (tvMode && document.visibilityState === "visible") tvRequestWakeLock();
}
async function enterTvMode() {
  if (tvMode || tvEntering || !S.user || !S.data) return;
  tvEntering = true; /* antes de qualquer await: duplo clique não entra 2x */
  const generation = sessionGeneration;
  const userId = S.user.id;
  try {
  unlockCelebrationSound(); /* clique de entrada destrava aplausos/fogos */
  rouletteAudio(); /* e o som da festa da roleta */
  const previousMonth = S.month;
  S.month = todaySP().slice(0, 7); /* TV é resultado ao vivo do mês atual */
  try {
    await loadState();
  } catch (e) {
    if (generation === sessionGeneration && S.user && S.user.id === userId)
      S.month = previousMonth; /* mês volta a combinar com os dados na tela */
    throw e;
  }
  /* Logout/401 ou troca de usuário durante a carga: não abre a TV
     com dados da sessão anterior por cima do login. */
  if (generation !== sessionGeneration || !S.user || S.user.id !== userId || !S.data)
    return;
  tvMode = true;
  tvSetSlide(0);
  syncRoulettePresence(); /* entrou na TV neste aparelho: não é uso no notebook */
  tvLastSlideHtml = null;
  tvReturnFocus = document.activeElement;
  const overlay = document.createElement("div");
  overlay.className = "tv-mode";
  overlay.setAttribute("role", "region");
  overlay.setAttribute("aria-label", "Modo TV da sala de reunião");
  overlay.innerHTML = `
    <header class="tv-head">
      <div class="tv-brand">
        ${brandLogoHtml("tv-ss")}
      </div>
      <div class="tv-head-right">
        <span class="tv-live"><span class="tv-live-dot" aria-hidden="true"></span> AO VIVO</span>
        <span class="tv-month">${esc(monthLabel(S.month))}</span>
        <span class="tv-date">${esc(tvDateText())}</span>
        <span class="tv-clock">${esc(tvClockText())}</span>
        <button type="button" class="tv-exit" data-tv-exit title="Sair do Modo TV (Esc)">✕ Sair</button>
      </div>
    </header>
    <main class="tv-stage" aria-live="off"></main>
    <footer class="tv-foot">
      <button type="button" class="tv-nav" data-tv-prev aria-label="Tela anterior">‹</button>
      <div class="tv-dots" role="group" aria-label="Telas do Modo TV">
        ${TV_SLIDES.map((slide, i) => `<button type="button" class="tv-dot" data-tv-slide="${i}" aria-label="${esc(slide.label)}"><span>${esc(slide.label)}</span></button>`).join("")}
      </div>
      <button type="button" class="tv-nav" data-tv-next aria-label="Próxima tela">›</button>
      <span class="tv-hint">Troca sozinho · Roleta ao vivo fica mais tempo · Esc para sair</span>
    </footer>`;
  document.body.appendChild(overlay);
  document.body.classList.add("tv-open");
  /* CRM atrás da TV fora do Tab/leitor de tela enquanto a TV
   * está aberta (M10); a festa, fora do #app, continua por cima. */
  const appBehind = $("#app");
  if (appBehind && "inert" in appBehind) appBehind.inert = true;
  overlay.querySelector("[data-tv-exit]").addEventListener("click", exitTvMode);
  overlay.querySelector("[data-tv-prev]").addEventListener("click", () => tvAdvance(-1));
  overlay.querySelector("[data-tv-next]").addEventListener("click", () => tvAdvance(1));
  $$("[data-tv-slide]", overlay).forEach((dot) =>
    dot.addEventListener("click", () => {
      if (TV_SLIDES[tvSlide].id === "roleta" && tvRouletteHoldMs() > 0) return;
      tvSetSlide(Number(dot.dataset.tvSlide) || 0);
      renderTvSlide(); tvArmRotation();
    }));
  document.addEventListener("keydown", onTvKeydown, true);
  document.addEventListener("fullscreenchange", onTvFullscreenChange);
  document.addEventListener("visibilitychange", onTvVisibility);
  renderTvSlide();
  tvArmRotation();
  startRouletteTvPoll(); /* giro do gestor aparece ao vivo aqui */
  tvRefreshTimer = setInterval(tvRefreshData, TV_REFRESH_MS);
  /* Relógio alinhado ao minuto: acorda logo após a virada, sem
     ficar até 20 s atrasado em relação à hora real. */
  const armTvClock = () => {
    const now = Date.now();
    tvClockTimer = setTimeout(() => {
      if (!tvMode) return;
      const clock = document.querySelector(".tv-clock");
      const clockText = tvClockText();
      if (clock && clock.textContent !== clockText) clock.textContent = clockText;
      const date = document.querySelector(".tv-date");
      const dateText = tvDateText();
      if (date && date.textContent !== dateText) date.textContent = dateText;
      armTvClock();
    }, 60000 - (now % 60000) + 60);
  };
  armTvClock();
  tvRequestWakeLock();
  try {
    if (overlay.requestFullscreen) {
      await overlay.requestFullscreen();
      tvFullscreen = !!document.fullscreenElement;
    }
  } catch (e) { tvFullscreen = false; /* sem tela cheia do navegador: overlay já cobre tudo */ }
  if (!tvMode || generation !== sessionGeneration
      || !S.user || S.user.id !== userId || !overlay.isConnected) {
    /* Sessão encerrou durante a tela cheia: não deixa fullscreen
       órfão por cima do login. */
    if (document.fullscreenElement) {
      try { document.exitFullscreen(); } catch (e) { /* já saiu */ }
    }
    return;
  }
  const exitBtn = overlay.querySelector("[data-tv-exit]");
  if (exitBtn && tvMode && exitBtn.isConnected) exitBtn.focus({ preventScroll: true });
  } finally {
    tvEntering = false;
  }
}
function exitTvMode() {
  if (!tvMode) return;
  tvMode = false;
  if (tvRotateTimer) { clearTimeout(tvRotateTimer); tvRotateTimer = null; }
  if (tvRefreshTimer) { clearInterval(tvRefreshTimer); tvRefreshTimer = null; }
  if (tvClockTimer) { clearTimeout(tvClockTimer); tvClockTimer = null; }
  stopRouletteTvPoll();
  document.removeEventListener("keydown", onTvKeydown, true);
  document.removeEventListener("fullscreenchange", onTvFullscreenChange);
  document.removeEventListener("visibilitychange", onTvVisibility);
  tvReleaseWakeLock();
  const overlay = document.querySelector(".tv-mode");
  if (overlay) overlay.remove();
  document.body.classList.remove("tv-open");
  const appBehind = $("#app");
  if (appBehind && "inert" in appBehind) appBehind.inert = false;
  if (tvFullscreen && document.fullscreenElement) {
    tvFullscreen = false;
    try { document.exitFullscreen(); } catch (e) { /* já saiu */ }
  } else tvFullscreen = false;
  /* A TV força o mês atual: redesenha o app p/ seletor e dados
     voltarem sincronizados ao sair. */
  if (S.user && S.data) renderApp();
  if (tvReturnFocus && tvReturnFocus.isConnected && typeof tvReturnFocus.focus === "function")
    tvReturnFocus.focus({ preventScroll: true });
  tvReturnFocus = null;
}

/* ============================================================
   GRÁFICOS (barras CSS, sem biblioteca)
   ============================================================ */
function barChart(rows, gold) {
  if (!rows.length || rows.every((r) => !r.total))
    return emptyState("Sem vendas aprovadas neste mês", canWrite() ? "Feche uma venda: aprovada pelo administrativo, ela faz o gráfico ganhar vida." : "Quando o administrativo aprovar a primeira venda, o gráfico ganha vida.", "graficos", canWrite() ? ctaAction("new-sale", "Fechamento ganho") : ctaTab("vendas", "Ver as vendas"));
  const max = Math.max(1, ...rows.map((r) => r.total));
  const sum = rows.reduce((acc, r) => acc + (r.total || 0), 0);
  return rows.map((r) => {
    const share = sum > 0 ? (r.total / sum) * 100 : 0;
    return `<div class="chart-row"><span class="chart-name">${esc(r.name)}</span>
    <div class="chart-track" role="img" aria-label="${esc(r.name)}: ${fmtMoney(r.total)}, ${fmtPct(share)} de participação"><div class="chart-fill ${gold ? "gold" : ""}" style="width:${(r.total / max) * 100}%"></div></div>
    <span class="chart-val" title="${esc(r.name)}: ${fmtMoney(r.total)} · ${fmtPct(share)} de participação">${fmtMoneyShort(r.total)} <span class="muted">· ${fmtPct(share)}${r.count != null ? ` (${plural(r.count, "cota", "cotas")})` : ""}</span></span></div>`;
  }).join("");
}
/* ============================================================
   PUBLICAÇÕES — 50 por dia por vendedor (regra do Flavio,
   2026-12-17). Vendedor lança no fim do dia por canal; o que
   faltar vira saldo devedor e a meta do próximo dia útil é
   50 + saldo. Gestão vê o gráfico por vendedor/canal.
   ============================================================ */
const PUB_CHANNELS = [
  ["tiktok", "TikTok", "#111827"],
  ["facebook", "Facebook/Marketplace", "#1877f2"],
  ["instagram", "Instagram", "#d6336c"],
  ["whatsapp", "WhatsApp", "#1fa855"],
  ["outras", "Outras redes", "#d4af37"]
];
const pubData = () => (D() && D().publications) || {
  dailyGoal: 50, channels: [], today: todaySP(), entries: [], pauses: [],
  summary: [], chart: { dia: { rows: [] }, semana: { rows: [] }, mes: { rows: [] } }
};
const pubSummaryOf = (sellerId) => pubData().summary.find((r) => r.sellerId === sellerId) || null;
const pubEntryOf = (sellerId, date) => pubData().entries
  .find((e) => e.sellerId === sellerId && e.date === date) || null;
/* Rascunhos de Publicações em memória, no padrão da grade de
   publicações: números por canal + links por vendedor+data e motivo
   da pausa por vendedor+data sobrevivem a troca de aba, de
   vendedor/data e a re-render (festa/refresh). Somem ao salvar,
   ao voltar ao valor já lançado, ao sair ou recarregar a página. */
const pubDrafts = new Map();
const pubPauseDrafts = new Map();
const pubDraftKey = (sellerId, date) => String(sellerId || "") + "|" + String(date || "");
function pubSavedValues(sellerId, date) {
  const existing = pubEntryOf(sellerId, date);
  const channels = {};
  for (const [id] of PUB_CHANNELS)
    channels[id] = existing ? String((existing.channels || {})[id] || 0) : "";
  return { channels, links: existing ? (existing.links || []).join("\n") : "" };
}
function pubDraftEqualsSaved(draft, sellerId, date) {
  if (!draft) return true;
  const saved = pubSavedValues(sellerId, date);
  if (String(draft.links || "") !== saved.links) return false;
  return PUB_CHANNELS.every(([id]) =>
    String(draft.channels[id] == null ? "" : draft.channels[id]) === saved.channels[id]);
}
function pubDraftFor(sellerId, date) {
  const key = pubDraftKey(sellerId, date);
  const draft = pubDrafts.get(key) || null;
  if (draft && pubDraftEqualsSaved(draft, sellerId, date)) {
    pubDrafts.delete(key);
    return null;
  }
  return draft;
}
function capturePubDraft(sellerId, date) {
  const form = $("#pub-form");
  if (!form || !sellerId || !date) return;
  const channels = {};
  for (const [id] of PUB_CHANNELS) {
    const input = $("#pub-" + id, form);
    channels[id] = input ? input.value : "";
  }
  const linksEl = $("#pub-links", form);
  const draft = { channels, links: linksEl ? linksEl.value : "" };
  const key = pubDraftKey(sellerId, date);
  if (pubDraftEqualsSaved(draft, sellerId, date)) pubDrafts.delete(key);
  else pubDrafts.set(key, draft);
}
function capturePubPauseDraft(sellerId, date) {
  const input = $("#pub-pause-reason");
  if (!input || !sellerId || !date) return;
  const key = pubDraftKey(sellerId, date);
  if (input.value) pubPauseDrafts.set(key, input.value);
  else pubPauseDrafts.delete(key);
}
/* Meta do dia do formulário: hoje e histórico recente vêm do estado;
   campo do servidor (goalsByDate, 367 dias)
   é aceito se um dia vier. Dia antigo fora do histórico: null —
   nunca inventar 50 e induzir lançamento errado. */
function pubGoalForDate(pub, sum, sellerId, date, today, dayRow) {
  const num = (v) => (v != null && Number.isFinite(Number(v)) ? Number(v) : null);
  if (date === today && sum) return num(sum.todayGoal);
  if (dayRow) return num(dayRow.goal);
  const candidates = [
    sum && sum.goalsByDate ? sum.goalsByDate[date] : null,
    pub && pub.goalByDate && pub.goalByDate[sellerId]
      ? pub.goalByDate[sellerId][date] : null,
    sum && sum.selectedDate === date ? sum.selectedDateGoal : null,
    sum && sum.formDate === date ? sum.formGoal : null,
    pub && pub.selectedGoal && pub.selectedGoal.sellerId === sellerId
      && pub.selectedGoal.date === date ? pub.selectedGoal.goal : null,
  ];
  for (const candidate of candidates) {
    const goal = num(candidate);
    if (goal !== null) return goal;
  }
  return null;
}
function pubChartHtml() {
  const pub = pubData();
  const period = ["dia", "semana", "mes"].includes(S.pubPeriod) ? S.pubPeriod : "dia";
  const chart = (pub.chart && pub.chart[period]) || { rows: [] };
  const rows = chart.rows || [];
  const max = Math.max(1, ...rows.map((r) => r.total || 0));
  const periodLabel = period === "dia" ? "hoje, " + fmtDate(chart.start)
    : period === "semana" ? "semana de " + fmtDate(chart.start) + " a " + fmtDate(chart.end)
      : monthLabel(S.month);
  const legend = PUB_CHANNELS.map(([, label, color]) =>
    `<span class="pub-legend-item"><span class="pub-dot" style="background:${color}"></span>${esc(label)}</span>`).join("");
  const body = rows.length ? rows.map((r, i) => {
    const sum = pubSummaryOf(r.sellerId);
    const segments = PUB_CHANNELS.map(([id, label, color]) => {
      const value = (r.channels && r.channels[id]) || 0;
      if (!value) return "";
      return `<span class="pub-seg" style="width:${(value / max) * 100}%;background:${color}" title="${esc(label)}: ${fmtNum(value)}"></span>`;
    }).join("");
    const badges = [
      sum && sum.alert ? `<span class="badge badge-bad">⚠ Saldo ${fmtNum(sum.balance)}</span>` : "",
      sum && !sum.todayLaunched && sum.todayBase > 0
        ? `<span class="badge badge-warn">Não lançou hoje</span>` : "",
      sum && sum.todayLaunched && sum.missingToday > 0
        ? `<span class="badge badge-warn">Faltaram ${fmtNum(sum.missingToday)} hoje</span>` : "",
      sum && sum.todayLaunched && sum.missingToday === 0 && sum.todayGoal > 0
        ? `<span class="badge badge-ok">Meta de hoje batida</span>` : ""
    ].join(" ");
    return `<button type="button" class="pub-row ${S.pubDetailSeller === r.sellerId ? "selected" : ""}"
      data-action="pub-detail" data-id="${esc(r.sellerId)}"
      aria-label="${esc(r.name)}: ${fmtNum(r.total)} publicações em ${esc(periodLabel)}. Toque para ver o detalhe.">
      <span class="pub-rank">${i + 1}º</span>
      <span class="pub-row-main">
        <span class="pub-row-head"><strong>${esc(r.name)}</strong>${badges}</span>
        <span class="pub-track" role="img" aria-hidden="true">${segments}</span>
        <span class="pub-row-sub">${PUB_CHANNELS.map(([id, label]) =>
          `${esc(label)}: <strong>${fmtNum((r.channels && r.channels[id]) || 0)}</strong>`).join(" · ")}</span>
      </span>
      <span class="pub-total">${fmtNum(r.total)}<small>publicações</small></span>
    </button>`;
  }).join("")
    : emptyState("Nenhum vendedor para mostrar",
      isGestor() ? "Cadastre os vendedores na aba Equipe e o gráfico de publicações começa aqui."
        : "Quando houver vendedores cadastrados, o gráfico aparece aqui.",
      "publicacoes", isGestor() ? ctaAction("new-seller", "+ Novo vendedor") : "");
  return `<section class="card pub-chart-card">
    <div class="pub-chart-head">
      <div><h3>${isAdmin() || isGestor() ? "Gráfico de publicações por vendedor" : "Suas publicações"}</h3>
      <p class="hint">Quem mais publica, dividido por canal — ${esc(periodLabel)}. Toque num vendedor para ver meta, saldo e histórico.</p></div>
      <div class="pub-periods" role="group" aria-label="Período do gráfico de publicações">
        ${[["dia", "Dia"], ["semana", "Semana"], ["mes", "Mês"]].map(([id, label]) =>
          `<button type="button" class="btn btn-sm ${period === id ? "btn-gold" : "btn-ghost"}"
            data-action="pub-period" data-period="${id}" aria-pressed="${period === id}">${label}</button>`).join("")}
      </div>
    </div>
    <div class="pub-legend">${legend}</div>
    <div class="pub-rows">${body}</div>
  </section>`;
}
function pubDetailHtml() {
  const pub = pubData();
  const sellerId = S.pubDetailSeller
    || (pub.summary[0] && pub.summary[0].sellerId) || "";
  const sum = pubSummaryOf(sellerId);
  if (!sum) return "";
  const seller = sellerById(sellerId);
  const entries = pub.entries.filter((e) => e.sellerId === sellerId).slice(0, 10);
  const history = (sum.history || []).slice(0, 14).map((r) => `<div class="pub-history-row">
      <span><strong>${esc(fmtDate(r.date))}</strong>
      ${r.paused ? `<span class="badge badge-gray">Pausado${r.pauseReason ? " · " + esc(r.pauseReason) : ""}</span>` : ""}
      ${!r.workday && !r.paused ? `<span class="badge badge-gray">Fim de semana</span>` : ""}
      ${r.late ? `<span class="badge badge-warn">Lançamento atrasado</span>` : ""}
      ${r.adjustment > 0 ? `<span class="badge badge-royal">Saldo retirado pela gestão: ${fmtNum(r.adjustment)}</span>` : ""}
      ${r.base > 0 && !r.launched && r.date < pub.today ? `<span class="badge badge-bad">Não lançou</span>` : ""}</span>
      <span class="muted">Meta ${fmtNum(r.goal)} · fez <strong>${fmtNum(r.done)}</strong> · saldo ${fmtNum(r.balanceAfter)}</span>
    </div>`).join("");
  const entryRows = entries.length ? entries.map((e) => `<div class="pub-history-row">
      <span><strong>${esc(fmtDate(e.date))}</strong> · ${fmtNum(e.total)} publicações
      ${e.late ? `<span class="badge badge-warn">Atrasado</span>` : ""}
      ${(e.corrections || []).length ? `<span class="badge badge-royal">Corrigido ${fmtNum(e.corrections.length)}x</span>` : ""}
      <small class="muted" style="display:block">Lançado por ${esc(e.createdByName || "—")} em ${esc(fmtDate(e.createdAt))} às ${esc(TIME_SP_FMT.format(new Date(e.createdAt)))}
      · ${PUB_CHANNELS.map(([id, label]) => `${esc(label)} ${fmtNum((e.channels || {})[id] || 0)}`).join(" · ")}</small>
      ${(e.links || []).length ? `<small style="display:block">${e.links.map((link) =>
        `<a href="${esc(safeUrl(link))}" target="_blank" rel="noopener noreferrer">Ver publicação</a>`).join(" · ")}</small>` : ""}</span>
    </div>`).join("")
    : `<p class="hint">Nenhum lançamento ainda. No fim do dia, o vendedor lança aqui quantas publicações fez em cada canal.</p>`;
  return `<section class="card" style="margin-top:16px">
    <h3>${esc(sum.name)}${seller && seller.teamId && teamById(seller.teamId) ? ` <span class="muted">· ${esc(teamById(seller.teamId).name)}</span>` : ""}</h3>
    <p class="hint">Meta de hoje: <strong>${fmtNum(sum.todayGoal)}</strong> · fez hoje: <strong>${fmtNum(sum.todayDone)}</strong>
    · saldo devedor: <strong>${fmtNum(sum.balance)}</strong> · próxima meta: <strong>${fmtNum(sum.nextGoal)}</strong>
    · sequência batendo a meta: <strong>${plural(sum.streak, "dia", "dias")}</strong>
    ${sum.alert ? ` · <span class="badge badge-bad">⚠ Saldo a partir de ${fmtNum(sum.alertBalance || pub.alertBalance || 100)}: conversa de gestão</span>` : ""}</p>
    <h4 class="pub-subtitle">Histórico do saldo</h4>
    <div class="pub-history">${history || `<p class="hint">Sem histórico ainda.</p>`}</div>
    <h4 class="pub-subtitle">Últimos lançamentos</h4>
    <div class="pub-history">${entryRows}</div>
  </section>`;
}
function viewPublicacoes() {
  const pub = pubData();
  const today = pub.today || todaySP();
  const activeSellers = (D().sellers || []).filter((s) => s.active !== false);
  let formHtml = "";
  if (isAdmin()) {
    formHtml = `<section class="card"><h3>Acompanhamento da gestão</h3>
      <p class="hint">O administrativo acompanha o gráfico e o saldo de cada vendedor em leitura. Quem lança são os vendedores, no fim do dia, e a gestão pode lançar ou corrigir por eles.</p></section>`;
  } else if (!isGestor() && !S.user.sellerId) {
    formHtml = emptyState("Acesso sem vendedor vinculado",
      "Seu login de vendedor ainda não está ligado a um cadastro. Fale com o gestor para vincular e liberar o lançamento das publicações.",
      "publicacoes", "");
  } else if (isGestor() && !activeSellers.length) {
    formHtml = emptyState("Nenhum vendedor cadastrado ainda",
      "Cadastre os vendedores na aba Equipe. Depois, cada um lança as publicações do dia aqui, no celular ou no notebook.",
      "publicacoes", ctaAction("new-seller", "+ Novo vendedor"));
  } else {
    const formSellerId = isGestor()
      ? (activeSellers.some((s) => s.id === S.pubFormSeller) ? S.pubFormSeller : activeSellers[0].id)
      : S.user.sellerId;
    const formDate = /^\d{4}-\d{2}-\d{2}$/.test(S.pubFormDate || "") ? S.pubFormDate : today;
    const sum = pubSummaryOf(formSellerId);
    const existing = pubEntryOf(formSellerId, formDate);
    const dayRow = sum && (sum.history || []).find((r) => r.date === formDate);
    const goal = pubGoalForDate(pub, sum, formSellerId, formDate, today, dayRow);
    const draft = pubDraftFor(formSellerId, formDate);
    const done = draft
      ? PUB_CHANNELS.reduce((total, [id]) =>
          total + Math.max(0, Math.round(Number(draft.channels[id]) || 0)), 0)
      : existing ? existing.total : 0;
    const dailyGoal = (sum && sum.dailyGoal) || pub.dailyGoal || 50;
    formHtml = `<section class="card pub-form-card">
      <h3>${existing ? "Corrigir lançamento" : "Lançar publicações do dia"}</h3>
      <p class="hint">No fim do dia, preencha quantas publicações fez em cada canal e salve. Fica guardado no CRM com data, hora e nome — e o que faltar acumula para o próximo dia útil.</p>
      <div class="pub-goal" role="status" data-pub-goal="${goal == null ? "" : goal}">
        <span>${formDate === today ? "Sua meta de hoje" : "Meta de " + esc(fmtDate(formDate))}</span>
        <strong>${goal == null ? "Meta não informada para este dia" : fmtNum(goal) + " publicações"}</strong>
        <small id="pub-goal-note">${goal == null
          ? `${existing ? `Já lançado: ${fmtNum(existing.total)}. ` : ""}${sum && sum.startDate && formDate < sum.startDate
              ? `Dia anterior ao início da contagem (${esc(fmtDate(sum.startDate))}): lance os números reais daquele dia e o servidor recalcula meta e saldo ao salvar.`
              : "Dia fora do histórico recente: lance os números reais daquele dia e o servidor recalcula meta e saldo ao salvar."}`
          : existing
            ? `Já lançado: ${fmtNum(existing.total)} de ${fmtNum(goal)}${goal - existing.total > 0 ? ` · faltaram ${fmtNum(goal - existing.total)}` : " · meta batida"}`
            : sum && sum.balanceBeforeToday > 0 && formDate === today
              ? `${fmtNum(dailyGoal)} do dia + ${fmtNum(sum.balanceBeforeToday)} de saldo devedor`
              : `${fmtNum(dailyGoal)} publicações divididas entre os canais`}</small>
      </div>
      <form id="pub-form" novalidate>
        <div class="form-grid">
          ${isGestor() ? field("Vendedor", `<select id="pub-seller" name="pub-seller">${sellerOptions(formSellerId, "", true)}</select>`, { id: "pub-seller" }) : ""}
          ${field("Data", `<input id="pub-date" name="pub-date" type="date" value="${esc(formDate)}" max="${esc(today)}">`,
            { id: "pub-date", help: formDate < today ? "Dia anterior: o lançamento entra marcado como atrasado." : "" })}
          ${PUB_CHANNELS.map(([id, label, color]) => field(label,
            `<input id="pub-${id}" name="pub-${id}" data-pub-channel="${id}" type="number" inputmode="numeric" min="0" max="1000" step="1"
              value="${esc(draft ? draft.channels[id] : existing ? String((existing.channels || {})[id] || 0) : "")}" placeholder="0">`,
            { id: "pub-" + id, className: "pub-channel-field" })).join("")}
          ${field("Links das publicações (opcional)",
            `<textarea id="pub-links" name="pub-links" placeholder="Cole um link por linha. Link repetido no mesmo dia não conta duas vezes.">${esc(draft ? draft.links : existing ? (existing.links || []).join("\n") : "")}</textarea>`,
            { id: "pub-links", full: true })}
        </div>
        <div class="pub-form-foot">
          <p class="pub-live-total" role="status">Total lançado: <strong id="pub-total">${fmtNum(done)}</strong>${goal == null ? "" : " de " + fmtNum(goal)}
          <span id="pub-live-note" class="muted">${goal == null ? "· confira os números reais do dia" : goal - done > 0 ? `· faltam ${fmtNum(goal - done)}` : "· meta batida"}</span></p>
          <button type="submit" class="btn btn-gold" id="pub-save">${existing ? "Salvar correção" : "Salvar publicações"}</button>
        </div>
        <div id="pub-form-error" style="margin-top:12px"></div>
      </form>
    </section>`;
  }
  const summaryCards = (isGestor() || isAdmin()) && pub.summary.length
    ? `<section class="card" style="margin-top:16px"><h3>Meta de hoje e saldo por vendedor</h3>
      <p class="hint">Quem não lançou aparece destacado. Saldo a partir de ${fmtNum(pub.alertBalance || 100)} pede conversa de gestão.</p>
      <div class="pub-summary-grid">${pub.summary.map((r) => `<button type="button" class="pub-summary ${r.alert ? "alert" : ""} ${!r.todayLaunched && r.todayBase > 0 ? "missing" : ""}"
        data-action="pub-detail" data-id="${esc(r.sellerId)}">
        <strong>${esc(r.name)}</strong>
        <span>Meta hoje <b>${fmtNum(r.todayGoal)}</b> · fez <b>${fmtNum(r.todayDone)}</b></span>
        <span>Saldo devedor <b>${fmtNum(r.balance)}</b> · próxima meta <b>${fmtNum(r.nextGoal)}</b></span>
        ${r.alert ? `<span class="badge badge-bad">⚠ Saldo alto</span>`
          : !r.todayLaunched && r.todayBase > 0 ? `<span class="badge badge-warn">Não lançou hoje</span>`
          : r.missingToday > 0 ? `<span class="badge badge-warn">Faltaram ${fmtNum(r.missingToday)} hoje</span>`
          : r.todayGoal > 0 ? `<span class="badge badge-ok">Meta de hoje batida</span>` : `<span class="badge badge-gray">Sem meta hoje</span>`}
      </button>`).join("")}</div></section>`
    : "";
  const goalHtml = isGestor() ? `<section class="card" style="margin-top:16px">
      <h3>Meta diária de publicações</h3>
      <p class="hint">Meta padrão da equipe hoje: <strong>${fmtNum(pub.dailyGoal || 50)} por dia</strong>${pub.pendingGoal != null ? ` · a partir de ${esc(fmtDate(pub.pendingFrom))}: <strong>${fmtNum(pub.pendingGoal)} por dia</strong>` : ""}. Mudança vale <strong>a partir de amanhã</strong>: hoje, os dias já lançados e o saldo devedor acumulado não mudam.</p>
      <form id="pub-goal-form" novalidate><div class="form-grid">
        ${field("Meta padrão da equipe (por dia)", `<input id="pub-goal-team" name="pub-goal-team" type="number" inputmode="numeric" min="1" max="500" step="1" value="${esc(pub.pendingGoal != null ? pub.pendingGoal : (pub.dailyGoal || 50))}">`, { id: "pub-goal-team" })}
      </div>
      <div class="pub-form-foot"><span class="muted">Quem tem meta individual não é afetado pela padrão.</span><button type="submit" class="btn btn-gold">Salvar meta da equipe</button></div>
      <div id="pub-goal-error" style="margin-top:12px"></div></form>
      ${activeSellers.length ? `<h4 class="pub-subtitle">Meta individual por vendedor (opcional)</h4>
      <p class="hint">Para novato ou quem está em outro ritmo. Deixe o número e salve; "Usar padrão" volta para a meta da equipe. Também vale a partir de amanhã.</p>
      <div class="pub-history">${activeSellers.map((seller) => {
        const sum = pubSummaryOf(seller.id);
        const current = sum ? sum.dailyGoal : (pub.dailyGoal || 50);
        const pending = sum && sum.pendingGoal !== undefined ? sum.pendingGoal : null;
        const hasIndividual = !!(sum && (sum.individualGoal || pending != null));
        return `<div class="pub-history-row">
          <span><strong>${esc(seller.name)}</strong> <span class="muted">· hoje ${fmtNum(current)}/dia${sum && sum.individualGoal ? " (individual)" : " (padrão)"}${pending != null ? ` · amanhã ${fmtNum(pending)}/dia` : sum && sum.pendingFrom ? ` · amanhã volta ao padrão` : ""}</span></span>
          <span style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
            <input data-pub-goal-seller="${esc(seller.id)}" type="number" inputmode="numeric" min="1" max="500" step="1"
              value="${esc(pending != null ? pending : current)}" aria-label="Meta diária de ${esc(seller.name)}" style="width:96px">
            <button type="button" class="btn btn-royal btn-sm" data-action="pub-goal-save" data-id="${esc(seller.id)}">Salvar</button>
            ${hasIndividual ? `<button type="button" class="btn btn-ghost btn-sm" data-action="pub-goal-reset" data-id="${esc(seller.id)}">Usar padrão</button>` : ""}
          </span>
        </div>`;
      }).join("")}</div>` : ""}
    </section>` : "";
  const pauseSellerSel = S.pubPauseSeller === "__all__" ? "__all__"
    : activeSellers.some((s) => s.id === S.pubPauseSeller)
      ? S.pubPauseSeller : (activeSellers[0] && activeSellers[0].id);
  const pauseHtml = isGestor() && activeSellers.length ? `<section class="card" style="margin-top:16px">
      <h3>Pausar meta (folga, férias, atestado ou feriado)</h3>
      <p class="hint">Dia pausado não gera meta nova e o saldo recalcula na hora — a mensagem ao salvar mostra o saldo novo. Pode pausar dia que já passou (feriado esquecido) e, p/ feriado da loja inteira, escolha "Todos os vendedores ativos". Saldo de outros dias continua.</p>
      <form id="pub-pause-form" novalidate><div class="form-grid">
        ${field("Vendedor", `<select id="pub-pause-seller" name="pub-pause-seller"><option value="__all__" ${pauseSellerSel === "__all__" ? "selected" : ""}>Todos os vendedores ativos (feriado da equipe)</option>${sellerOptions(
          pauseSellerSel === "__all__" ? "" : pauseSellerSel, "", true)}</select>`, { id: "pub-pause-seller" })}
        ${field("Data da pausa", `<input id="pub-pause-date" name="pub-pause-date" type="date" value="${esc(S.pubPauseDate || today)}">`, { id: "pub-pause-date" })}
        ${field("Motivo", `<input id="pub-pause-reason" name="pub-pause-reason" placeholder="Ex.: feriado, folga, férias, atestado" value="${esc(pubPauseDrafts.get(pubDraftKey(
          pauseSellerSel,
          S.pubPauseDate || today)) || "")}">`, { id: "pub-pause-reason", full: true })}
      </div>
      <div class="pub-form-foot"><span></span><button type="submit" class="btn btn-royal">Pausar este dia</button></div>
      <div id="pub-pause-error" style="margin-top:12px"></div></form>
      ${pub.pauses.length ? `<h4 class="pub-subtitle">Dias pausados</h4><div class="pub-history">${pub.pauses.slice(0, 20).map((pause) =>
        `<div class="pub-history-row"><span><strong>${esc(pause.sellerName || sellerName(pause.sellerId))}</strong> · ${esc(fmtDate(pause.date))}
        <span class="badge badge-gray">${esc(pause.reason || "Pausado")}</span></span>
        <button type="button" class="btn btn-ghost btn-sm" data-action="pub-pause-remove" data-id="${esc(pause.id)}">Desfazer pausa</button></div>`).join("")}</div>` : ""}
    </section>` : "";
  const zeroSellerSel = activeSellers.some((x) => x.id === S.pubZeroSeller)
    ? S.pubZeroSeller : (activeSellers[0] && activeSellers[0].id);
  const zeroSum = zeroSellerSel ? pubSummaryOf(zeroSellerSel) : null;
  const zeroHtml = isGestor() && activeSellers.length ? `<section class="card" style="margin-top:16px">
      <h3>Retirar saldo devedor manualmente</h3>
      <p class="hint">Selecione o vendedor, confira o saldo dele e retire de uma vez. Não apaga nenhum lançamento — fica registrado quem retirou, de quem, quanto e quando. Saldo e meta do dia recalculam na hora.</p>
      <form id="pub-zero-form" novalidate><div class="form-grid">
        ${field("Vendedor", `<select id="pub-zero-seller" name="pub-zero-seller">${activeSellers.map((x) => {
          const sum = pubSummaryOf(x.id);
          return `<option value="${esc(x.id)}" ${x.id === zeroSellerSel ? "selected" : ""}>${esc(x.name)} — saldo devedor ${fmtNum(sum ? sum.balance : 0)}</option>`;
        }).join("")}</select>`, { id: "pub-zero-seller" })}
        ${field("Motivo (opcional)", `<input id="pub-zero-reason" name="pub-zero-reason" placeholder="Ex.: feriado, acerto da gestão">`, { id: "pub-zero-reason" })}
      </div>
      <div class="pub-form-foot"><span class="muted">${zeroSum
        ? `Saldo devedor atual: <strong>${fmtNum(zeroSum.balance)}</strong> · meta de hoje: <strong>${fmtNum(zeroSum.todayGoal)}</strong>`
        : ""}</span><button type="submit" class="btn btn-royal" ${zeroSum && zeroSum.balance > 0 ? "" : "disabled"}>Retirar saldo devedor</button></div>
      <div id="pub-zero-error" style="margin-top:12px"></div></form>
      ${(pub.balanceAdjustments || []).length ? `<h4 class="pub-subtitle">Retiradas de saldo</h4><div class="pub-history">${pub.balanceAdjustments.slice(0, 20).map((adj) =>
        `<div class="pub-history-row"><span><strong>${esc(adj.sellerName || sellerName(adj.sellerId))}</strong> · ${fmtNum(adj.amount)} retirado(s) em ${esc(fmtDate(adj.date))}
        <span class="badge badge-gray">${esc(adj.reason || "Retirada manual")}</span>
        <small class="muted" style="display:block">por ${esc(adj.createdByName || "gestão")}</small></span>
        <button type="button" class="btn btn-ghost btn-sm" data-action="pub-zero-remove" data-id="${esc(adj.id)}">Desfazer retirada</button></div>`).join("")}</div>` : ""}
    </section>` : "";
  return `${formHtml}
  <div style="margin-top:16px">${pubChartHtml()}</div>
  ${summaryCards}
  ${pubDetailHtml()}
  ${zeroHtml}
  ${goalHtml}
  ${pauseHtml}`;
}

/* Quem mais fecha por indicação (2026-12-18): ranking por vendedor
   com fechamentos e valor aprovado no ciclo + quem mais indica.
   Vendedor vê só o dele (o servidor já filtra); gestão vê todos. */
function referralsHtml() {
  const ref = D().referrals || { bySeller: [], topReferrers: [], totalCount: 0, totalValue: 0 };
  const rows = ref.bySeller || [];
  const max = Math.max(1, ...rows.map((r) => r.count || 0));
  const leader = rows.find((r) => r.count > 0);
  return `<section class="card" aria-label="Quem mais fecha por indicação">
    <h3>🤝 Quem mais fecha por indicação</h3>
    <p class="hint">Fechamentos por indicação aprovados em ${esc(monthLabel(S.month))} — só venda aprovada conta, igual ao ranking.${ref.scope === "proprio" ? " Você está vendo só os seus." : ""} ${ref.totalCount ? `<strong>${plural(ref.totalCount, "fechamento por indicação", "fechamentos por indicação")} · ${fmtMoney(ref.totalValue)}</strong>${leader ? ` · Líder: <strong>${esc(leader.name)}</strong>` : ""}` : ""}</p>
    ${rows.some((r) => r.count > 0) ? rows.map((r, i) => `<div class="chart-row">
        <span class="chart-name">${i + 1}º ${esc(r.name)}</span>
        <div class="chart-track" role="img" aria-label="${esc(r.name)}: ${plural(r.count, "fechamento por indicação", "fechamentos por indicação")}, ${fmtMoney(r.total)}"><div class="chart-fill gold" style="width:${((r.count || 0) / max) * 100}%"></div></div>
        <span class="chart-val" title="${esc(r.name)}: ${plural(r.count, "fechamento por indicação", "fechamentos por indicação")} · ${fmtMoney(r.total)}">${plural(r.count, "fechamento", "fechamentos")} <span class="muted">· ${fmtMoneyShort(r.total)}</span></span>
      </div>`).join("")
      : emptyState("Nenhum fechamento por indicação aprovado neste mês", "Quando um cliente indicado fechar e o administrativo aprovar, o ranking de indicação ganha vida aqui. Marque a captação como Indicação e quem indicou no cadastro do cliente.", "leads", canWrite() ? ctaAction("new-lead", "+ Novo lead") : ctaTab("leads", "Ver os leads"))}
    ${(ref.topReferrers || []).length ? `<h4 style="margin:16px 0 8px">Quem mais indica</h4>
      <div class="record-meta">${ref.topReferrers.map((who, i) => `<span class="badge ${i === 0 ? "badge-gold" : "badge-gray"}">${i + 1}º ${esc(who.name)} · ${plural(who.count, "fechamento", "fechamentos")} · ${fmtMoneyShort(who.total)}</span>`).join("")}</div>` : ""}
  </section>`;
}

/* Premiação / Destaques (pedido do Flavio, 2026-12-20): mês,
   trimestre e ano, SÓ para gestores. Busca sob demanda em
   /api/premiacao (o servidor barra administrativo/vendedor com
   403) — nada disso entra no carregamento geral do CRM. */
let premLoading = false;
let premFailedKey = "";
let premFailedAt = 0;
function premKey() { return S.premPeriodo + "|" + S.premRef; }
function ensurePremiacao() {
  if (!isGestor() || premLoading) return;
  const key = premKey();
  if (S.premData && S.premKey === key) return;
  if (key === premFailedKey && Date.now() - premFailedAt < 20000) return;
  const generation = sessionGeneration;
  const userId = S.user.id;
  premLoading = true;
  api("/api/premiacao?periodo=" + encodeURIComponent(S.premPeriodo)
    + "&ref=" + encodeURIComponent(S.premRef))
    .then((data) => {
      if (generation !== sessionGeneration || !S.user || S.user.id !== userId) return;
      if (key !== premKey()) return;
      S.premData = data; S.premKey = key; S.premError = "";
    })
    .catch((e) => {
      if (generation !== sessionGeneration || !S.user || S.user.id !== userId) return;
      if (e && e.sessionEnded) return;
      S.premError = userErrorMessage(e);
      premFailedKey = key; premFailedAt = Date.now();
    })
    .finally(() => {
      premLoading = false;
      if (S.user && S.tab === "premiacao" && isGestor()) renderApp();
    });
}
function premPeriodLabel(data) {
  if (!data) return "";
  if (data.periodo === "mes") return monthLabel(data.ref);
  if (data.periodo === "ano") return "Ano de " + data.ref.slice(0, 4);
  const tri = Math.floor((Number(data.ref.slice(5, 7)) - 1) / 3) + 1;
  return tri + "º trimestre de " + data.ref.slice(0, 4)
    + " (" + monthLabel(data.ref) + " a " + monthLabel(shiftMonth(data.ref, 2)) + ")";
}
function viewPremiacao() {
  ensurePremiacao();
  ensureRouletteManager();
  const data = S.premData && S.premKey === premKey() ? S.premData : null;
  const periodBtn = (id, label) => `<button type="button" class="btn ${S.premPeriodo === id ? "btn-gold" : "btn-ghost"} btn-sm"
    data-action="prem-periodo" data-periodo="${id}" aria-pressed="${S.premPeriodo === id}">${label}</button>`;
  const head = `<section class="card prem-card">
    <h3>🏅 Premiação e destaques <span class="badge badge-gold">Só gestores</span></h3>
    <p class="hint">Quem mais vendeu no mês, no trimestre e no ano. Critério: <strong>só venda aprovada conta</strong>, pela data da venda (venda de teste fica fora). Publicações e indicações fechadas aparecem como destaques complementares. O prêmio quem define é a gestão — aqui só está quem merece.</p>
    <div class="prem-controls" role="group" aria-label="Período da premiação">
      ${periodBtn("mes", "Mês")}${periodBtn("trimestre", "Trimestre")}${periodBtn("ano", "Ano")}
      <span class="prem-nav">
        <button type="button" class="btn btn-ghost btn-sm" data-action="prem-prev" aria-label="Período anterior">‹ Anterior</button>
        <strong>${data ? esc(premPeriodLabel(data)) : "Carregando…"}</strong>
        <button type="button" class="btn btn-ghost btn-sm" data-action="prem-next" aria-label="Próximo período">Próximo ›</button>
      </span>
    </div>
  </section>`;
  const roulette = `<div class="roulette-layout">${rouletteStageHtml({})}${rouletteEditorHtml()}</div>`;
  if (!data) {
    return head + roulette + `<section class="card" style="margin-top:16px">${S.premError
      ? `<div class="error-box" role="alert">${esc(S.premError)}</div>
         <button class="btn btn-gold btn-sm" style="margin-top:10px" data-action="prem-retry">Tentar de novo</button>`
      : `<p class="hint" role="status">Apurando os destaques do período…</p>`}</section>`;
  }
  const rows = data.ranking || [];
  const hl = data.highlights || {};
  const titleOf = data.periodo === "ano" ? "Melhor vendedor do ano"
    : data.periodo === "trimestre" ? "Melhor vendedor do trimestre" : "Melhor vendedor do mês";
  const highlightCard = (label, row, valueHtml) => `<div class="prem-highlight">
      <span>${label}</span>
      ${row ? `<strong>${esc(row.name)}</strong><small>${valueHtml}</small>`
        : `<strong>—</strong><small>Sem registro no período</small>`}
    </div>`;
  const highlights = `<section class="card" style="margin-top:16px">
    <h3>Destaques de ${esc(premPeriodLabel(data))}</h3>
    <p class="hint">Total da empresa no período: <strong>${fmtMoney(data.totals.salesTotal)}</strong> em ${plural(data.totals.salesCount, "venda aprovada", "vendas aprovadas")} · ${plural(data.totals.referralCount, "fechamento por indicação", "fechamentos por indicação")} · ${fmtNum(data.totals.publicationsTotal)} publicações lançadas.</p>
    <div class="prem-highlights">
      ${highlightCard("👑 " + titleOf, hl.bestSeller, hl.bestSeller
        ? `${fmtMoney(hl.bestSeller.salesTotal)} · ${plural(hl.bestSeller.salesCount, "venda", "vendas")}` : "")}
      ${highlightCard("🎯 Mais vendas fechadas", hl.mostSales, hl.mostSales
        ? `${plural(hl.mostSales.salesCount, "venda aprovada", "vendas aprovadas")} · ticket médio ${fmtMoney(hl.mostSales.ticketAverage)}` : "")}
      ${highlightCard("📣 Mais publicações", hl.mostPublications, hl.mostPublications
        ? `${fmtNum(hl.mostPublications.publicationsTotal)} publicações em ${plural(hl.mostPublications.publicationDays, "dia lançado", "dias lançados")}` : "")}
      ${highlightCard("🤝 Mais indicações fechadas", hl.mostReferrals, hl.mostReferrals
        ? `${plural(hl.mostReferrals.referralCount, "fechamento", "fechamentos")} · ${fmtMoney(hl.mostReferrals.referralTotal)}` : "")}
    </div>
  </section>`;
  const medals = ["🥇", "🥈", "🥉"];
  const ranking = `<section class="card" style="margin-top:16px">
    <h3>Ranking de vendas do período</h3>
    <p class="hint">Ordenado pelo valor aprovado. Empate no valor desempata por quantidade de vendas e depois por indicações fechadas.</p>
    ${rows.length ? `<div class="prem-rows">${rows.map((r, i) => `<div class="prem-row${i === 0 && r.salesTotal > 0 ? " prem-row-first" : ""}">
        <span class="prem-pos">${medals[i] || (i + 1) + "º"}</span>
        <span class="prem-who"><strong>${esc(r.name)}</strong>${r.active === false ? ` <span class="badge badge-gray">Desligado</span>` : ""}
          <small>${plural(r.salesCount, "venda aprovada", "vendas aprovadas")} · ticket médio ${fmtMoney(r.ticketAverage)} · ${plural(r.referralCount, "indicação fechada", "indicações fechadas")} · ${fmtNum(r.publicationsTotal)} publicações</small></span>
        <strong class="prem-total">${fmtMoney(r.salesTotal)}</strong>
      </div>`).join("")}</div>`
      : emptyState("Nenhum vendedor cadastrado ainda",
        "Cadastre a equipe na aba Equipe. Quando as vendas forem aprovadas, os destaques do mês, do trimestre e do ano aparecem aqui.",
        "premiacao", ctaTab("equipe", "Ir para Equipe"))}
  </section>`;
  return head + roulette + highlights + ranking;
}

/* ---------- Treinamentos: bônus de quem bate a meta (2026-12-28) ----------
 * Aba liberada só pra quem bateu a meta do ciclo (servidor decide;
 * nome vem do login). Vendas no método do Flavio + Oratória em
 * níveis + videoaulas de postura/gestos + desafio do dia. */
let trainLoading = false;
function ensureTraining() {
  if (trainLoading || S.trainData) return;
  trainLoading = true;
  api("/api/training").then((data) => { S.trainData = data; S.trainError = ""; })
    .catch((e) => { if (!e.sessionEnded) S.trainError = userErrorMessage(e); })
    .finally(() => { trainLoading = false; if (S.tab === "treinamentos") renderApp(); });
}
const TRAIN_VENDAS = [
  ["Bem primeiro, consórcio depois", "O cliente quer comprar o bem: casa, carro, moto, máquina, terra. Faça ele sonhar com o bem e mostre que você entrega a solução. Nada de consórcio logo de cara — o meio só é nomeado no final, quando ele já entendeu que consegue comprar. Ele sai da empresa sabendo que é consórcio, sem garantia nem data de contemplação.", "Cliente entra querendo casa e pergunta de cara: 'isso é consórcio?'. Qual a condução certa?", ["Confirmar na hora e já abrir a tabela de parcelas pra ele comparar", "Negar que é consórcio e só contar depois da assinatura", "Fazer ele sonhar com a casa, mostrar que consegue comprar e nomear o meio no final, sem esconder nada", "Falar só da parcela baixa e deixar o bem pra depois"], 2],
  ["Levantamento rápido na ligação", "Antes da baia: tem entrada? Pode pagar parcela? Mora de aluguel? É o único decisor? Casado ou solteiro? Quem mais decide? Traga cliente malhado pro fechamento.", "Na ligação, o cliente tem entrada e parcela, mas diz que precisa falar com a esposa. O que o levantamento manda fazer?", ["Fechar só com ele mesmo, sem a esposa saber", "Convidar os dois pra reunião na baia, já sabendo entrada, parcela e quem decide", "Mandar a proposta completa no WhatsApp pra esposa aprovar sozinha", "Desistir, porque cliente casado nunca fecha"], 1],
  ["Crédito antes da casa", "Quem quer visitar primeiro: as casas existem, são de corretores parceiros, e corretor só leva quem já tem algo liberado — financiamento, carta de crédito ou compra à vista. Primeiro verifica o crédito no nome dele, depois visita. Nunca diga que a imagem é ilustrativa.", "Cliente insiste: 'só visito se for na casa do anúncio, hoje'. Qual a quebra certa?", ["Dizer que a imagem do anúncio é ilustrativa e mostrar outra casa", "Passar o endereço pra ele ir sozinho e depois voltar", "Marcar a visita hoje e verificar o crédito depois, pra não perder o cliente", "Explicar que as casas são de corretores parceiros, que só levam quem tem algo liberado — primeiro o crédito no nome dele, depois a visita"], 3],
  ["Analogia do supermercado", "Senhor Raimundo, o senhor vai no supermercado, enche o carrinho, vai no caixa e na hora de pagar não tem. Consegue levar as compras pra casa? Não. Com a casa é igual: primeiro o crédito liberado, depois a visita.", "Na analogia, o 'caixa do supermercado' representa o quê na venda da casa?", ["O momento de verificar se ele tem crédito liberado pra comprar", "A entrada que ele paga na assinatura", "A assembleia do grupo", "A visita com o corretor parceiro"], 0],
  ["Antecipação de compra", "O lance embutido se chama antecipação de compra. Valorize muito essa ideia, repita até fixar: é o lance por parte da empresa que antecipa a compra do bem. Cliente só fecha se tiver lance da empresa.", "Cliente pergunta: 'esse lance embutido sai do meu bolso?'. Como responder no método?", ["Sim, é um valor a mais que você junta todo mês", "É a antecipação de compra: o lance por parte da empresa que antecipa a compra do seu bem", "É um desconto que a administradora dá na adesão", "É a entrada que você já tem guardada"], 1],
  ["Grupo em andamento", "Não é consórcio convencional de só parcela e bem no final. Trabalhamos com grupos em andamento, consolidados, contemplando 10, 15, 20 consorciados através da antecipação de compra.", "Qual frase diferencia nosso trabalho sem prometer o que não pode?", ["Aqui você pega o bem no primeiro mês, garantido", "Aqui a parcela é a menor do mercado", "Não é o consórcio convencional de só pagar parcela: são grupos em andamento, consolidados, contemplando pelo lance", "Aqui não precisa de entrada nem de renda"], 2],
  ["Venda de impacto na baia", "Cliente de Tucuruí fecha presencial, na baia de atendimento. Quem quer resolver tudo pelo celular não recebe tudo por mensagem: insista pra vir à empresa. Ligação, videochamada e fechamento online só pra cliente de fora.", "Cliente mora em Tucuruí, tem entrada e parcela, mas só quer resolver pelo celular. E agora?", ["Mandar tudo por mensagem pra não perder a venda", "Oferecer videochamada, que é mais rápido", "Insistir pra vir à empresa e fechar na baia, com dois horários pra escolher", "Passar o preço final e esperar ele decidir sozinho"], 2],
  ["Objeção: quero ver e testar", "Carro, moto, máquina: o bem existe com parceiros, mas ver/testar é depois do crédito liberado — ninguém entrega bem pra teste sem capacidade de compra verificada. Conduza pro crédito primeiro, sem inventar endereço.", "Cliente quer testar a moto do anúncio antes de qualquer conversa. Qual a condução?", ["Marcar o teste amanhã e falar de crédito depois", "Dizer que a foto é ilustrativa e a moto de verdade é outra", "Inventar um endereço pra ele ir ver a moto", "O bem existe com parceiro; primeiro verificamos seu crédito e, com algo liberado, você vê e testa"], 3],
  ["Sem promessa de contemplação", "Nunca dê garantia nem prometa data de contemplação. Contemplação é por sorteio ou lance nas assembleias. Venda honesta: adesão e código altos, sim, sem enganar.", "Cliente diz: 'só fecho se você garantir a contemplação em 6 meses'. Qual a resposta que mantém a venda e a honestidade?", ["Não damos garantia de data: contemplação é por sorteio ou lance, e a antecipação de compra é o que acelera sua compra", "Garanto em 6 meses, pode confiar", "Assino um papel aqui prometendo a data", "Falo que garanto, mas não coloco no contrato"], 0],
  ["Fechamento e indicação", "No fechamento: ficha completa, renda de pelo menos 4x a parcela, pré-checagem registrada no CRM e pedir indicação — indicação ajuda na liberação da antecipação de compra.", "Parcela de R$ 2.500 e renda do cliente de R$ 8.000. O que acontece no fechamento ganho?", ["Fecha normal, renda não importa", "Fecha se ele tiver entrada alta", "Não finaliza: a renda tem que ser pelo menos 4x a parcela (R$ 10.000), salvo liberação do gestor registrada", "Fecha prometendo contemplação mais rápida"], 2],
];
const TRAIN_ORATORIA = [
  ["Básico", "Respiração e base", "Pés na largura do quadril, ombros relaxados, respiração pela barriga. Fale 1 minuto sobre seu sonho sem prender o ar."],
  ["Básico", "Voz que chega longe", "Projete a voz pro fundo da sala sem gritar. Leia um versículo em voz alta, devagar."],
  ["Básico", "Dicção limpa", "Trava-línguas por 2 minutos: o rato roeu a roupa do rei de Roma. Depois fale sua apresentação."],
  ["Básico", "Pausa que pesa", "Silêncio antes da frase forte. Conte uma história curta usando 3 pausas de propósito."],
  ["Básico", "Olhar um por um", "Termine cada frase olhando pra uma pessoa. Treine apresentando a SS pra sala imaginária."],
  ["Básico", "Abertura forte", "Primeiros 10 segundos decidem. Abra com pergunta ou frase de impacto, sem 'boa tarde, meu nome é'."],
  ["Intermediário", "História que prende", "Conte uma conquista real: dor, virada, resultado. 2 minutos, sem ler."],
  ["Intermediário", "Gestos que desenham", "Mãos na caixa entre cintura e peito, gesto acompanha a palavra. Apresente a antecipação de compra gesticulando."],
  ["Intermediário", "Movimento com intenção", "Caminhe pra mudar de ideia, pare pra dizer a ideia. Nada de pêndulo."],
  ["Intermediário", "Ritmo e energia", "Varie velocidade e volume: rápido na empolgação, lento no ponto sério."],
  ["Intermediário", "Sem vícios de linguagem", "Corte 'né', 'tipo', 'ééé'. Grave 2 minutos e conte os vícios."],
  ["Intermediário", "Fechamento que fica", "Termine com chamada clara e frase repetível. Nada de 'era isso, obrigado'."],
  ["Avançado", "Palco grande", "Presença pra 500 pessoas: gesto amplo, voz projetada, pausa longa."],
  ["Avançado", "Motivar a equipe", "Discurso de segunda de manhã: meta, sangue nos olhos, janeiro é nosso — sem passar medo."],
  ["Avançado", "Improviso sob pressão", "Tema sorteado, 30 segundos pra pensar, 2 minutos falando sem travar."],
  ["Avançado", "Emoção com verdade", "Fé e gratidão na fala, do seu jeito, sem decorar. Conte de onde você veio."],
  ["Avançado", "Dominar a câmera", "Vídeo de bom dia no carro: olhar na lente, versículo, ideia central, chamada pra ação em 60 segundos."],
  /* Etapa nova (2026-12-30, pedido do Flavio): entra antes da prova
     final na ordem de estudo, mas com id estável oratoria-19 para não
     deslocar os ids oratoria-01..18 nem invalidar progresso existente. */
  ["Avançado", "Negociar e se posicionar", "Defenda o preço e a condição sem recuar e sem nervosismo: ouça a objeção inteira sem interromper, responda com calma e firmeza voltando pro bem e pra antecipação de compra, faça a proposta e sustente o silêncio depois dela — quem fala primeiro, cede. Sem prometer contemplação nem data. Prova falada: o cliente diz 'tá caro, vou pensar'; responda em voz alta ouvindo, posicionando e fechando com dois horários pra reunião na baia.", "oratoria-19"],
  ["Avançado", "Prova final: palestra de 5 minutos", "Palestra completa: abertura forte, história, 3 pontos, fechamento que fica na cabeça.", "oratoria-18"],
];
/* Organização Financeira (2026-12-30, pedido do Flavio): vendedor que
 * organiza o dinheiro não quebra no mês fraco. 12 etapas em níveis,
 * quiz difícil com alternativas embaralhadas a cada abertura, sem
 * promessa de rentabilidade garantida nem recomendação de
 * investimento como certeza. Ids financas-01..12 estáveis. */
const TRAIN_FINANCAS = [
  ["Básico", "Por que vendedor quebra vendendo bem", "Comissão é irregular: mês de pico e mês fraco. Quem gasta no pico como se todo mês fosse pico quebra no primeiro mês fraco — mesmo vendendo bem. Os dois erros clássicos: gastar antes de guardar e misturar o dinheiro pessoal com o do trabalho. Vender bem é metade; segurar o que ganhou é a outra metade.", "Vendedor bateu o melhor mês da vida e trocou de carro financiado em 48x. No mês seguinte vendeu pouco. Qual foi o erro de organização?", ["Não ter vendido mais no mês fraco", "Ter assumido parcela fixa de mês de pico com renda que é variável", "Ter guardado dinheiro em vez de investir tudo", "Ter comemorado a meta com a equipe"], 1],
  ["Básico", "Separar contas: pessoal x trabalho", "Dinheiro de trabalho (transporte, almoço de rua, roupa de apresentação, celular) e dinheiro pessoal não moram na mesma conta. Separe: uma conta pro trabalho, outra pra vida. Pix e cartão com consciência: cada Pix é uma decisão — antes de pagar, pergunte 'isso é essencial, estilo de vida ou construção?'. Cartão não é renda extra, é dívida com data marcada.", "Caiu a comissão e o vendedor pagou mercado, gasolina de trabalho, parcela do tênis e aluguel tudo da mesma conta, sem saber quanto sobrou. Qual o primeiro ajuste?", ["Pedir adiantamento pra empresa todo mês", "Usar o limite do cartão pra organizar", "Separar conta do trabalho e conta pessoal e classificar cada gasto antes do Pix", "Anotar tudo no fim do mês, de cabeça"], 2],
  ["Básico", "Orçamento de renda variável", "Quem ganha por comissão não orça pelo melhor mês: orça pelo mês fraco. Liste quanto entra num mês ruim e quanto sai de essencial (moradia, comida, transporte, contas). Divisão prática de referência: essencial primeiro, guardar em segundo, estilo de vida com o que sobra — e não o contrário. Mês bom não aumenta o custo fixo; aumenta o que você guarda.", "Num mês fraco entram R$ 2.000 e o essencial custa R$ 1.700. No mês de pico entram R$ 6.000. Qual a conduta certa com os R$ 4.000 a mais?", ["Subir o padrão de vida pra acompanhar o pico", "Guardar a maior parte: o custo fixo continua cabendo no mês fraco", "Financiar um bem porque 'agora dá'", "Emprestar pra família toda, que depois volta"], 1],
  ["Básico", "Guardar antes de gastar", "A ordem que funciona: caiu a comissão, primeiro separa a parte de guardar (nem que seja 10%), depois paga as contas e vive com o resto. Quem guarda 'o que sobrar' nunca guarda, porque nunca sobra. Automatize: transferência programada no dia que a comissão cai, pra conta separada que você não usa no dia a dia.", "Comissão de R$ 3.000 caiu hoje. Qual a primeira movimentação de quem se organizou?", ["Pagar o cartão inteiro, inclusive compras futuras", "Separar a parte de guardar antes de qualquer gasto", "Comemorar e guardar o que sobrar no fim do mês", "Adiantar parcelas de financiamento de estilo de vida"], 1],
  ["Intermediário", "Reserva de emergência", "Reserva é o colchão do mês fraco: meta inicial de 3 a 6 meses do seu custo essencial, guardada onde tem liquidez (sacar rápido, sem perda) e segurança — conta remunerada ou renda fixa de liquidez diária, por exemplo. Comece pequeno e automático: R$ 50 por semana já cria o hábito. Reserva não é investimento pra render muito; é pra você nunca depender de empréstimo caro.", "Vendedor juntou R$ 4.000 de reserva e um amigo oferece 'dobrar em 60 dias' num esquema. O que a reserva manda fazer?", ["Entrar com metade, pra não ficar de fora", "Não mexer: reserva é liquidez e segurança, não aposta", "Entrar com tudo, porque reserva parada perde valor", "Usar a reserva pra financiar um carro melhor"], 1],
  ["Intermediário", "Sair das dívidas caras", "Rotativo do cartão e cheque especial são as dívidas mais caras que existem: pague primeiro as de maior juro, negocie o restante e pare de financiar estilo de vida. Ordem prática: liste tudo que deve, ataque o juro maior, negocie parcela que cabe no mês fraco e, enquanto houver dívida cara, guardar além do mínimo da reserva espera. Dívida cara comendo a comissão é trabalhar pro banco.", "Vendedor deve R$ 2.000 no rotativo do cartão e R$ 2.000 num empréstimo consignado barato. Sobrou R$ 500. Onde vai?", ["Metade em cada uma, pra ser justo", "No consignado, que é dívida 'séria'", "No rotativo, porque o juro dele é o que mais cresce", "Guarda os R$ 500 e ignora as duas"], 2],
  ["Intermediário", "Nome limpo é ferramenta de trabalho", "Seu nome é sua ferramenta: nome sujo trava crédito, financiamento do seu próprio bem e até oportunidade de crescimento. Pague contas em dia, não empreste o nome pra ninguém, confira seu CPF de vez em quando e trate limite de cartão como teto de emergência, não como salário. Quem vende conquista pro cliente tem que cuidar da própria.", "Um primo pede pra financiar uma moto no seu nome, 'ele paga certinho'. Qual a resposta de quem cuida do nome?", ["Aceitar, família é família", "Aceitar só se ele der uma entrada", "Não emprestar o nome: se ele atrasar, quem fica sujo e sem crédito é você", "Financiar no nome de outro vendedor"], 2],
  ["Intermediário", "Meta financeira ligada à meta de vendas", "Sonho sem número e prazo é só vontade. Transforme: quanto custa, até quando, quanto guardar por ciclo. Ligue com a meta de vendas: 'batendo R$ 350 mil no ciclo, guardo tanto; batendo R$ 500 mil, tanto'. Quem sabe pra onde o dinheiro vai corre atrás da meta com outro sangue — e a premiação vira degrau do sonho, não gasto da semana.", "Vendedor quer uma moto de R$ 18.000 em 12 meses. Qual o plano organizado?", ["Esperar um mês de pico e financiar o resto", "Guardar R$ 1.500 por mês, ligando o valor à meta de vendas de cada ciclo", "Pedir emprestado e pagar com a comissão futura", "Comprar uma mais cara agora, porque motivação ajuda a vender"], 1],
  ["Avançado", "Investir o básico, sem milagre", "Depois da reserva pronta e sem dívida cara, o básico bem feito vence: renda fixa com liquidez e segurança pra objetivos de curto prazo, e estudo antes de qualquer risco maior. Desconfie de promessa de rentabilidade garantida e alta — retorno garantido muito acima do mercado é sinal de golpe. Ninguém aqui promete ganho: investir é construir devagar, com dinheiro que não faz falta no mês.", "Aparece um 'investimento' prometendo 5% ao mês garantido, sem risco. Qual a leitura certa?", ["É oportunidade rara, entra rápido", "Garantia de retorno alto não existe: é sinal de golpe", "Testa com a reserva inteira pra ver", "Se um conhecido ganhou, é seguro"], 1],
  ["Avançado", "Impostos e formalização", "Crescendo na empresa, sua renda cresce — e a parte de imposto e formalização precisa acompanhar. Guarde uma parte de cada comissão pras obrigações, não misture tudo como se fosse salário líquido e, quando fizer sentido pro seu caso (MEI, autônomo, empresa), procure um contador pra decidir com número na mão. Regra fiscal muda e cada caso é um caso: quem decide é o contador, não o grupo de WhatsApp.", "Vendedor passou a ganhar bem todo mês e nunca separou nada pra imposto. Qual o passo certo?", ["Continuar assim, imposto é só pra empresa grande", "Separar uma parte de cada comissão e procurar um contador pra formalizar do jeito certo", "Colocar tudo no nome de um parente", "Gastar rápido antes que 'peguem' o dinheiro"], 1],
  ["Avançado", "Mentalidade de construção", "Mentalidade de escassez gasta pra provar que venceu; mentalidade de construção guarda pra vencer de verdade. Celebrar é cultura da SS — roleta, premiação, destaque — mas premiação inteligente vira reserva ou degrau da meta, não só festa. Salário em dia e comissão são pra construir patrimônio: casa, terra, reserva, liberdade. Quem constrói, um dia vira representante e master.", "Vendedor girou a roleta e ganhou um vale de R$ 500 no Pix. Qual uso combina com mentalidade de construção?", ["Torrar no mesmo dia pra comemorar direito", "Jogar na reserva ou na meta do sonho — e comemorar sem torrar", "Emprestar pra quem pediu primeiro", "Comprar roupa de marca pra postar"], 1],
  ["Avançado", "Prova final: seu plano de 90 dias", "Monte seu plano de 90 dias e escreva ele: 1) contas separadas; 2) custo essencial do mês fraco; 3) percentual que guarda de cada comissão antes de gastar; 4) meta da reserva e quanto falta; 5) dívida cara que vai atacar primeiro (se tiver); 6) sonho com valor e prazo ligado à sua meta de vendas. Plano escrito e revisado toda semana vale mais que intenção boa.", "Qual plano de 90 dias está completo e organizado?", ["'Vou vender muito e guardar o que sobrar'", "Contas separadas, guardar 15% de cada comissão antes de gastar, reserva até 3 meses do essencial, quitar o rotativo e juntar pra entrada da casa em 12 meses", "'Vou investir em algo que dobre rápido e resolver tudo'", "'Mês que vem eu começo, quando a comissão for boa'"], 1],
];
const TRAIN_VIDEOS = [
  "Erros de linguagem corporal", "Postura de confiança ao falar em público",
  "O que fazer com as mãos ao apresentar", "Contato visual em apresentações",
  "Postura corporal com o cliente", "Linguagem corporal em vendas",
  "Carisma e presença", "Expressão corporal e gestos",
  "Movimentação no palco", "Presença de palco", "Oratória para câmera e vídeo",
];
const TRAIN_DESAFIOS = [
  "Fale 2 minutos sobre por que janeiro é nosso.", "Apresente a SS em 60 segundos como se fosse pra um cliente.",
  "Conte uma história de cliente que saiu do aluguel.", "Explique a antecipação de compra sem falar consórcio no começo.",
  "Motivação de segunda: fale pra equipe bater a meta.", "Fale sobre fé e trabalho em 2 minutos.",
  "Quebre a objeção 'quero visitar a casa primeiro' em voz alta.", "Abertura de palestra: primeiros 30 segundos que prendem.",
];
function trainDoneMap(data) {
  const map = {};
  (data.progress || []).forEach((x) => { if (!data.sellers || x.sellerId === data.sellerId) map[x.itemId] = x; });
  return map;
}
function trainItemHtml(id, title, body, done, locked, extra) {
  return `<div class="train-item${done ? " train-done" : ""}${locked ? " train-locked" : ""}">
    <div class="train-item-head"><strong>${done ? "✅" : locked ? "🔒" : "▶️"} ${esc(title)}</strong>
    ${done && done.score != null ? `<span class="badge badge-gold">Nota ${esc(String(done.score).replace(".", ","))}</span>` : ""}</div>
    <p class="hint">${esc(body)}</p>${locked ? `<p class="hint">Conclua a etapa anterior pra liberar esta.</p>` : (extra || "")}
  </div>`;
}
/* Catálogo numerado de treinamentos (2026-12-28): novos treinamentos
 * entram nesta lista e aparecem numerados na abertura da aba. */
const TRAIN_CATALOG = [
  { id: "vendas", icon: "🦅", title: "Treinamento de Vendas", desc: "Método SS etapa por etapa: bem primeiro, crédito antes da casa, antecipação de compra e fechamento na baia.", total: () => TRAIN_VENDAS.length + " etapas com quiz + simulação de clientes", progress: (done) => Object.keys(done).filter((k) => k.startsWith("vendas-")).length + "/" + TRAIN_VENDAS.length },
  { id: "oratoria", icon: "🎤", title: "Oratória", desc: "Básico, intermediário e avançado, com prática falada, negociação e posicionamento, e videoaulas de postura, gestos e movimentação.", total: () => TRAIN_ORATORIA.length + " etapas + " + TRAIN_VIDEOS.length + " videoaulas", progress: (done) => Object.keys(done).filter((k) => k.startsWith("oratoria-")).length + "/" + TRAIN_ORATORIA.length + " · vídeos " + Object.keys(done).filter((k) => k.startsWith("video-")).length + "/" + TRAIN_VIDEOS.length },
  { id: "financas", icon: "💰", title: "Organização Financeira", desc: "Comissão irregular sem quebrar: contas separadas, orçamento pelo mês fraco, reserva, sair das dívidas e construir patrimônio.", total: () => TRAIN_FINANCAS.length + " etapas com quiz", progress: (done) => Object.keys(done).filter((k) => k.startsWith("financas-")).length + "/" + TRAIN_FINANCAS.length },
];
function trainCatalogHtml(done, locked) {
  return `<div class="train-catalog">` + TRAIN_CATALOG.map((t, i) => `
    <button class="train-card" data-action="train-open" data-track="${t.id}" ${locked ? "disabled" : ""}>
      <span class="train-num">${i + 1}</span>
      <span class="train-card-body"><strong>${t.icon} ${esc(t.title)}</strong>
      <small>${esc(t.desc)}</small>
      <small>${esc(t.total())}${done ? " · progresso " + esc(t.progress(done)) : ""}</small></span>
      <span class="train-card-go">${locked ? "🔒" : "Abrir ›"}</span>
    </button>`).join("") + `</div>
    <p class="hint">Novos treinamentos entram nesta lista numerada conforme a gestão adicionar.</p>`;
}
/* Simulação de clientes dentro do Treinamento de Vendas (2026-12-28):
 * cliente simulado por regras no servidor do CRM, nota por fala,
 * termômetro e veredito final. Áudio = ditado do aparelho. */
function simHtml(data) {
  const sim = S.sim;
  const personas = data.simPersonas || [];
  const mySims = (data.sims || []).filter((x) => !data.sellers || x.sellerId === data.sellerId);
  const hist = mySims.length ? `<p class="hint">Suas reuniões: ${mySims.length} · última nota ${String(mySims[mySims.length - 1].nota).replace(".", ",")} (${mySims[mySims.length - 1].fecharia ? "fecharia ✅" : "não fecharia"})</p>` : "";
  if (!sim) {
    return `<h4>🎭 Simulação de clientes</h4>
      <p class="hint">Reunião simulada no método SS: bem primeiro, nada de consórcio de cara, crédito antes de visitar,
      antecipação de compra e fechamento na baia (online só pra cliente de fora). Responda digitando ou ditando por áudio,
      receba nota a cada fala e, no final, o veredito do cliente.</p>${hist}
      <div class="sim-grid">${personas.map((p) => `<button class="train-card sim-persona" data-action="sim-start" data-persona="${esc(p.id)}">
        <span class="train-card-body"><strong>${esc(p.name)}</strong>
        <small>${esc(p.segmentLabel)} · quer ${esc(p.bem)}</small>
        <small>${p.local ? "🏢 Baia presencial" : "📹 Videochamada (de fora)"} · nível ${p.level}</small></span></button>`).join("")}</div>
      <p><button class="btn btn-gold btn-sm" data-action="sim-start" data-persona="">🎲 Cliente surpresa</button></p>`;
  }
  const msgs = sim.msgs.map((m) => m.who === "cliente"
    ? `<div class="sim-msg sim-client"><strong>${esc(sim.persona.name)}</strong><p>${esc(m.text)}</p></div>`
    : `<div class="sim-msg sim-seller"><strong>Você ${m.score != null ? "· nota " + String(m.score).replace(".", ",") : ""}</strong><p>${esc(m.text)}</p>
       ${m.goods && m.goods.length ? `<small>✅ ${esc(m.goods.join("; "))}</small>` : ""}
       ${m.bads && m.bads.length ? `<small>⚠️ ${esc(m.bads.join("; "))}</small>` : ""}</div>`).join("");
  const verdict = sim.verdict ? `<section class="card train-celebrate" style="margin-top:12px">
      <h3>${sim.verdict.fecharia ? "🏆 Ele fecharia contigo, águia!" : "❌ Ele não fecharia contigo"}</h3>
      <p><strong>Veredito do cliente: nota ${String(sim.verdict.nota).replace(".", ",")} de 10</strong></p>
      <p>“${esc(sim.verdict.fala)}”</p>
      ${sim.verdict.convenceu.length ? `<p class="hint">O que convenceu: ${esc(sim.verdict.convenceu.join("; "))}</p>` : ""}
      ${sim.verdict.travou.length ? `<p class="hint">O que travou: ${esc(sim.verdict.travou.join("; "))}</p>` : ""}
      <p class="hint">O que faltou: ${esc(sim.verdict.faltou)}</p>
      <button class="btn btn-gold btn-sm" data-action="sim-start" data-persona="${esc(sim.persona.id)}">Repetir com o mesmo cliente</button>
      <button class="btn btn-ghost btn-sm" data-action="sim-reset">Escolher outro cliente</button></section>` : "";
  const input = sim.verdict ? "" : `<textarea id="sim-text" rows="4" maxlength="3000" style="width:100%"
      placeholder="Sua fala pro cliente… (digite ou dite por áudio)"></textarea>
    <p class="hint"><span id="sim-count">0</span>/3.000 caracteres</p>
    <button class="btn btn-ghost btn-sm" data-action="train-mic" data-item="sim">🎙️ Responder por áudio</button>
    <button class="btn btn-gold btn-sm" data-action="sim-reply">Enviar fala</button>`;
  return `<h4>🎭 Reunião com ${esc(sim.persona.name)} — ${esc(sim.persona.segmentLabel)}</h4>
    <p class="hint">${esc(sim.canal)} · quer ${esc(sim.persona.bem)} · fala ${Math.min(sim.step + 1, 5)} de 5</p>
    <p class="hint">🌡️ Termômetro de fechamento: <strong>${sim.temp}%</strong></p>
    <div class="train-bar"><span style="width:${sim.temp}%"></span></div>
    <div class="sim-chat">${msgs}</div>${input}${verdict}`;
}
function viewTreinamentos() {
  ensureTraining();
  const data = S.trainData;
  if (!data) return `<section class="card"><h3>🎓 Treinamentos</h3>${S.trainError
    ? `<div class="error-box" role="alert">${esc(S.trainError)}</div>` : `<p class="hint">Carregando…</p>`}</section>`;
  if (!data.unlocked) {
    const pctDone = Math.min(100, data.goal ? Math.round(data.currentTotal / data.goal * 100) : 0);
    return `<section class="card train-hero">
      <h3>🔒 Treinamentos — bônus de quem bate a meta</h3>
      <p>Olá, <strong>${esc(data.name)}</strong>. Treinamento de Vendas, Oratória e Organização Financeira são o prêmio de quem bate
      <strong>${fmtMoney(data.goal)}</strong> vendidos no ciclo. Bateu a meta, o CRM abre esta aba pra você automaticamente.</p>
      <p>Você já vendeu <strong>${fmtMoney(data.currentTotal)}</strong> neste ciclo (só venda aprovada conta).
      Faltam <strong>${fmtMoney(data.missing)}</strong>. Bora vender, águia! 🦅</p>
      <div class="train-bar"><span style="width:${pctDone}%"></span></div>
      <p class="hint">${pctDone}% da meta do bônus</p>${trainCatalogHtml(null, true)}</section>`;
  }
  const done = trainDoneMap(data);
  const celebrate = data.unlock && !data.unlock.celebratedAt && !data.unlock.gestor
    ? `<section class="card train-celebrate"><h3>🎉 Parabéns, ${esc(data.name)}!</h3>
       <p>Você bateu a meta e <strong>liberou a aba Treinamentos</strong>: Treinamento de Vendas, Oratória e Organização Financeira são seus.
       Faça bom proveito — quem treina, vende mais! 🏆</p>
       <button class="btn btn-gold btn-sm" data-action="train-celebrate">Bora treinar! 🚀</button></section>` : "";
  const desafioIdx = Math.floor(Date.now() / 86400000) % TRAIN_DESAFIOS.length;
  const desafioId = "desafio-" + todaySP();
  /* Quiz com alternativas embaralhadas a cada abertura (pedido do
     Flavio, 2026-12-28): a certa varia entre A, B, C e D pra ninguém
     decorar posição. O índice certo acompanha o embaralhamento.
     Vale para Vendas e Organização Financeira. */
  const trainQuizHtml = (id, pergunta, opcoes, certaIdx) => {
    const ordem = opcoes.map((opt, j) => ({ opt, certa: j === certaIdx }));
    for (let k = ordem.length - 1; k > 0; k--) {
      const r = Math.floor(Math.random() * (k + 1));
      [ordem[k], ordem[r]] = [ordem[r], ordem[k]];
    }
    const certaPos = ordem.findIndex((o) => o.certa);
    return `<p><strong>${esc(pergunta)}</strong></p>` + ordem.map((o, j) =>
      `<label class="train-opt"><input type="radio" name="quiz-${id}" value="${j}"> <strong>${"ABCD"[j]})</strong> ${esc(o.opt)}</label>`).join("")
      + `<button class="btn btn-gold btn-sm" data-action="train-quiz" data-item="${id}" data-correct="${certaPos}">Responder e concluir etapa</button>`;
  };
  const vendas = TRAIN_VENDAS.map((v, i) => {
    const id = "vendas-" + String(i + 1).padStart(2, "0");
    const prev = i === 0 || done["vendas-" + String(i).padStart(2, "0")];
    return trainItemHtml(id, (i + 1) + ". " + v[0], v[1], done[id], !prev,
      done[id] ? "" : trainQuizHtml(id, v[2], v[3], v[4]));
  }).join("");
  const financas = TRAIN_FINANCAS.map((f, i) => {
    const id = "financas-" + String(i + 1).padStart(2, "0");
    const prev = i === 0 || done["financas-" + String(i).padStart(2, "0")];
    return trainItemHtml(id, (i + 1) + ". [" + f[0] + "] " + f[1], f[2], done[id], !prev,
      done[id] ? "" : trainQuizHtml(id, f[3], f[4], f[5]));
  }).join("");
  const oratoriaId = (o, i) => o[3] || "oratoria-" + String(i + 1).padStart(2, "0");
  const oratoria = TRAIN_ORATORIA.map((o, i) => {
    const id = oratoriaId(o, i);
    const prev = i === 0 || done[oratoriaId(TRAIN_ORATORIA[i - 1], i - 1)];
    const practice = `<textarea id="practice-${id}" rows="3" placeholder="Escreva ou dite sua fala aqui (mínimo 40 caracteres)…" style="width:100%"></textarea>
      <button class="btn btn-ghost btn-sm" data-action="train-mic" data-item="${id}">🎙️ Ditar por áudio</button>
      <button class="btn btn-gold btn-sm" data-action="train-practice" data-item="${id}">Concluir prática</button>`;
    return trainItemHtml(id, (i + 1) + ". [" + o[0] + "] " + o[1], o[2], done[id], !prev, done[id] ? "" : practice);
  }).join("");
  const videos = TRAIN_VIDEOS.map((title, i) => {
    const id = "video-" + String(i + 1).padStart(2, "0");
    const url = "https://www.youtube.com/results?search_query=" + encodeURIComponent(title + " oratória português");
    const extra = `<a class="btn btn-ghost btn-sm" href="${url}" target="_blank" rel="noopener">▶️ Assistir no YouTube</a>
      ${done[id] ? "" : `<button class="btn btn-gold btn-sm" data-action="train-done" data-item="${id}">Assisti e fiz a prática</button>`}`;
    return trainItemHtml(id, (i + 1) + ". " + title, "Videoaula de postura, gestos e movimentação. Assista, preste atenção no corpo e faça a prática logo depois.", done[id], false, extra);
  }).join("");
  const count = (prefix, total) => Object.keys(done).filter((k) => k.startsWith(prefix)).length + "/" + total;
  const certBtn = (track, label, total, prefix) => {
    const n = Object.keys(done).filter((k) => k.startsWith(prefix)).length;
    return n >= total
      ? `<button class="btn btn-gold btn-sm" data-action="train-cert" data-track="${esc(label)}" data-prefix="${prefix}">🏆 Certificado ${esc(label)}</button>`
      : `<span class="badge badge-gray">Certificado ${esc(label)}: ${n}/${total} etapas</span>`;
  };
  const gestor = data.sellers ? `<section class="card" style="margin-top:16px">
    <h3>👑 Controle do gestor</h3>
    <p class="hint">Meta que libera os Treinamentos: <strong>${fmtMoney(data.goal)}</strong> no ciclo (só venda aprovada).
    <input id="train-goal" type="number" min="1" value="${esc(data.goal)}" style="width:140px">
    <button class="btn btn-gold btn-sm" data-action="train-goal-save">Salvar meta</button></p>
    <div class="train-table">${data.sellers.map((s) => `<div class="train-row">
      <span><strong>${esc(s.name)}</strong><small>${s.unlocked ? "Liberado" + (s.cycle ? " · ciclo " + esc(s.cycle) : "") + (s.manual ? " (manual)" : "") : "Travado · vendeu " + fmtMoney(s.currentTotal) + " no ciclo"}</small></span>
      <span>Vendas ${s.vendas}/10 · Simulações ${s.sims || 0}${s.simAvg != null ? " (média " + String(s.simAvg).replace(".", ",") + ")" : ""} · Oratória ${s.oratoria}/${TRAIN_ORATORIA.length} · Vídeos ${s.videos}/11 · Finanças ${s.financas || 0}/${TRAIN_FINANCAS.length}${s.avgScore != null ? " · média " + String(s.avgScore).replace(".", ",") : ""}</span>
      <button class="btn btn-ghost btn-sm" data-action="train-unlock" data-seller="${esc(s.sellerId)}" data-unlocked="${s.unlocked && s.manual ? "0" : "1"}">${s.unlocked && s.manual ? "Retirar liberação manual" : "Liberar manualmente"}</button>
    </div>`).join("") || "<p class='hint'>Nenhum vendedor cadastrado.</p>"}</div></section>` : "";
  const hero = `<section class="card train-hero">
    <h3>🎓 Treinamentos — bônus de quem bate a meta</h3>
    <p>Olá, <strong>${esc(data.name)}</strong>! Escolha um treinamento da lista:</p>
    ${trainCatalogHtml(done, false)}
    <p>${certBtn("vendas", "Treinamento de Vendas", 10, "vendas-")} ${certBtn("oratoria", "Oratória", TRAIN_ORATORIA.length, "oratoria-")} ${certBtn("financas", "Organização Financeira", TRAIN_FINANCAS.length, "financas-")}</p>
    <h4>🔥 Desafio do dia</h4><p>${esc(TRAIN_DESAFIOS[desafioIdx])}</p>
    ${done[desafioId] ? `<p class="hint">✅ Desafio de hoje feito. Amanhã tem tema novo!</p>`
      : `<textarea id="practice-${desafioId}" rows="3" placeholder="Sua fala do desafio…" style="width:100%"></textarea>
         <button class="btn btn-gold btn-sm" data-action="train-practice" data-item="${desafioId}">Concluir desafio do dia</button>`}
  </section>`;
  const back = `<p><button class="btn btn-ghost btn-sm" data-action="train-open" data-track="">‹ Todos os treinamentos</button></p>`;
  if (S.trainOpen === "vendas") {
    const mode = S.trainVendasMode === "sim" ? "sim" : "aula";
    const tabs = `<p><button class="btn ${mode === "aula" ? "btn-gold" : "btn-ghost"} btn-sm" data-action="train-vendas-mode" data-mode="aula">📚 Aula e quiz</button>
      <button class="btn ${mode === "sim" ? "btn-gold" : "btn-ghost"} btn-sm" data-action="train-vendas-mode" data-mode="sim">🎭 Simulação de clientes</button></p>`;
    return celebrate + back + `<section class="card"><h3>1. 🦅 Treinamento de Vendas</h3>
      <p class="hint">Progresso ${count("vendas-", 10)} · ${certBtn("vendas", "Treinamento de Vendas", 10, "vendas-")}</p>
      ${tabs}${mode === "sim" ? simHtml(data) : vendas}</section>`;
  }
  if (S.trainOpen === "oratoria")
    return celebrate + back + `<section class="card"><h3>2. 🎤 Oratória — básico, intermediário e avançado</h3>
      <p class="hint">Progresso ${count("oratoria-", TRAIN_ORATORIA.length)} · ${certBtn("oratoria", "Oratória", TRAIN_ORATORIA.length, "oratoria-")}</p>${oratoria}</section>
      <section class="card" style="margin-top:16px"><h3>📺 Videoaulas de postura, gestos e movimentação</h3>${videos}</section>`;
  if (S.trainOpen === "financas")
    return celebrate + back + `<section class="card"><h3>3. 💰 Organização Financeira — básico, intermediário e avançado</h3>
      <p class="hint">Progresso ${count("financas-", TRAIN_FINANCAS.length)} · ${certBtn("financas", "Organização Financeira", TRAIN_FINANCAS.length, "financas-")}</p>
      <p class="hint">Educação financeira pra quem vive de comissão: sem promessa de rentabilidade garantida e sem recomendação de investimento como certeza. Imposto e formalização, decida com um contador.</p>${financas}</section>`;
  return celebrate + hero + gestor;
}

function viewGraficos() {
  const c = D().charts || { bySeller: [], byTeam: [], bySegment: [], evolution: [], leadsWeekly: [] };
  const evo = c.evolution || [];
  const weekly = c.leadsWeekly || [];
  const weeklyMax = Math.max(1, ...weekly.map((w) => w.count || 0));
  const weekLabel = (iso) => {
    const [, m, day] = String(iso).split("-");
    return `${day}/${m}`;
  };
  const evoMax = Math.max(1, ...evo.map((e) => e.total));
  const evoSum = evo.reduce((acc, e) => acc + (e.total || 0), 0);
  return `${indicatorsHtml()}
  <div class="grid grid-2" style="margin-top:16px">
    <section class="card"><h3>Leads por semana</h3><p class="hint">Leads captados nas últimas 8 semanas, de segunda a domingo.</p>
      ${weekly.some((w) => w.count > 0) ? `<div class="evo weekly-evo">${weekly.map((w, i) => `<div class="evo-col">
          <span class="evo-val" title="Semana de ${fmtDate(w.start)} a ${fmtDate(w.end)}: ${plural(w.count, "lead", "leads")}">${w.count ? fmtNum(w.count) : ""}</span>
          <div class="evo-bar ${i === weekly.length - 1 ? "current" : ""}" role="img" aria-label="Semana de ${fmtDate(w.start)} a ${fmtDate(w.end)}: ${plural(w.count, "lead captado", "leads captados")}" style="height:${Math.max(2, ((w.count || 0) / weeklyMax) * 118)}px" title="Semana de ${fmtDate(w.start)} a ${fmtDate(w.end)}: ${plural(w.count, "lead", "leads")}"></div>
          <span class="evo-label">${weekLabel(w.start)}</span>
        </div>`).join("")}</div>`
      : emptyState("Nenhum lead nas últimas 8 semanas", canWrite() ? "Cadastre um lead e a evolução semanal começa aqui." : "Quando leads forem captados, a evolução semanal aparece aqui.", "leads", canWrite() ? ctaAction("new-lead", "+ Novo lead") : ctaTab("leads", "Ver os leads"))}
    </section>
    <section class="card"><h3>Produção por mês</h3><p class="hint">Total aprovado nos últimos 6 meses. A barra dourada é o mês selecionado.</p>
      ${evo.some((e) => e.total > 0) ? `<div class="evo">${evo.map((e) => `<div class="evo-col">
          <span class="evo-val" title="${esc(monthLabel(e.month))}: ${fmtMoney(e.total)} · ${plural(e.count, "venda real", "vendas reais")} · ticket médio ${fmtMoney(e.ticketAverage)}">${e.total ? fmtMoneyShort(e.total) : ""}</span>
          <div class="evo-bar ${e.month === S.month ? "current" : ""}" role="img" aria-label="${esc(monthLabel(e.month))}: ${fmtMoney(e.total)}, ${plural(e.count, "venda real", "vendas reais")}, ticket médio ${fmtMoney(e.ticketAverage)}${evoSum > 0 ? `, ${fmtPct((e.total / evoSum) * 100)} do período` : ""}" style="height:${Math.max(2, (e.total / evoMax) * 118)}px" title="${esc(monthLabel(e.month))}: ${fmtMoney(e.total)} · ${plural(e.count, "venda real", "vendas reais")} · ticket médio ${fmtMoney(e.ticketAverage)}"></div>
          <span class="evo-label">${esc(new Date(e.month + "-15T12:00:00").toLocaleDateString("pt-BR", { month: "short" }).replace(".", ""))}</span>
        </div>`).join("")}</div>`
      : emptyState("Sem produção ainda", "A produção mensal aparece conforme as vendas aprovadas forem se acumulando.", "graficos", canWrite() ? ctaAction("new-sale", "Fechamento ganho") : ctaTab("vendas", "Ver as vendas"))}
    </section>
    <section class="card"><h3>Vendido por vendedor</h3><p class="hint">Vendas aprovadas em ${esc(monthLabel(S.month))}.</p>
      ${barChart(c.bySeller)}</section>
    <section class="card"><h3>Vendido por equipe</h3><p class="hint">Total aprovado de cada equipe no mês.</p>
      ${barChart(c.byTeam, true)}</section>
    <section class="card"><h3>Vendas por segmento</h3><p class="hint">Veículos, imóveis, pesados, crédito rural e outros.</p>
      ${barChart((c.bySegment || []).map((s) => ({ name: SEGMENTS[s.segment] || s.segment, total: s.total, count: s.count })))}</section>
  </div>
  <div style="margin-top:16px">${referralsHtml()}</div>
  <div style="margin-top:16px">${pubChartHtml()}</div>`;
}

/* ============================================================
   Modal e ajudantes de formulário
   ============================================================ */
let modalCleanup = null;
let modalReturnFocus = null;
let modalInitialSnapshot = null;
let modalCloseHook = null; /* chamado ao fechar (ex.: ficha volta p/ conferência) */
/* Estado inicial dos campos p/ detectar formulário sujo (mudou vs. abriu). */
function modalSnapshot(root) {
  return $$("input,select,textarea", root || $("#modal-root"))
    .filter((el) => el.type !== "file") /* upload de documento salva na hora, não é rascunho */
    .map((el) => {
      if (el.type === "checkbox" || el.type === "radio") return (el.id || el.name) + "=" + (el.checked ? "1" : "0");
      return (el.id || el.name) + "=" + el.value;
    }).join("\u0001");
}
function refreshModalSnapshot() { modalInitialSnapshot = modalSnapshot(); }
function modalIsDirty() {
  if (modalInitialSnapshot == null || !$("#modal-root .modal")) return false;
  return modalSnapshot() !== modalInitialSnapshot;
}
function modalFocusable(root) {
  return $$("a[href],button:not([disabled]),input:not([type=hidden]):not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex='-1'])", root)
    .filter((el) => el.offsetParent !== null || el === document.activeElement);
}
/* Fechar pedindo confirmação se houver alteração não salva. */
function requestCloseModal() {
  if (!modalIsDirty()) { closeModal(); return; }
  const backdrop = $("#modal-root [data-backdrop]");
  if (!backdrop || $("[data-discard-confirm]", backdrop)) return;
  const box = document.createElement("div");
  box.setAttribute("data-discard-confirm", "");
  box.setAttribute("role", "alertdialog");
  box.setAttribute("aria-modal", "true");
  box.setAttribute("aria-labelledby", "discard-title");
  box.setAttribute("aria-describedby", "discard-text");
  box.className = "discard-confirm";
  box.style.cssText = "position:absolute;inset:0;display:flex;align-items:center;justify-content:center;background:rgba(6,16,38,.55);z-index:5;padding:18px;border-radius:inherit";
  box.innerHTML = `<div class="discard-card" style="background:var(--card,#fff);color:var(--ink,#10203c);border-radius:18px;padding:22px;max-width:420px;width:100%;box-shadow:0 22px 50px rgba(0,0,0,.35)">
    <h3 id="discard-title" style="margin:0 0 8px">Descartar alterações?</h3>
    <p id="discard-text" style="margin:0;line-height:1.55">Você alterou este formulário e ainda não salvou. Se fechar agora, perde o que digitou.</p>
    <div class="modal-actions" style="position:static;margin:18px 0 0;padding:0">
      <button type="button" class="btn btn-ghost" data-discard-stay>Continuar editando</button>
      <button type="button" class="btn btn-danger-solid" data-discard-yes>Descartar e fechar</button>
    </div></div>`;
  backdrop.appendChild(box);
  const stay = $("[data-discard-stay]", box);
  stay.addEventListener("click", () => { box.remove(); });
  $("[data-discard-yes]", box).addEventListener("click", () => closeModal());
  stay.focus({ preventScroll: true });
}
function openModal(title, subtitle, bodyHtml, opts) {
  opts = opts || {};
  const active = document.activeElement;
  /* Ao trocar de modal (ex.: ficha a partir da conferência), o retorno de
     foco continua sendo o botão que abriu o primeiro modal. */
  if (active && !$("#modal-root").contains(active)) modalReturnFocus = active;
  closeModal(true, { skipHook: true }); /* trocar de modal não é fechar */
  const root = $("#modal-root");
  const legend = bodyHtml.includes('class="req"')
    ? `<p class="required-legend small muted" style="margin:0 0 12px"><span class="req" aria-hidden="true">*</span> Campo obrigatório</p>` : "";
  root.innerHTML = `<div class="modal-backdrop" data-backdrop>
    <div class="modal ${opts.wide ? "wide" : ""}" role="dialog" aria-modal="true" aria-labelledby="modal-title"${subtitle ? ' aria-describedby="modal-subtitle"' : ""}>
      <div class="modal-head"><div style="flex:1"><h2 id="modal-title">${esc(title)}</h2>${subtitle ? `<p id="modal-subtitle">${esc(subtitle)}</p>` : ""}</div>
      <button class="modal-close" data-close aria-label="Fechar">✕</button></div>
      <div class="modal-body">${legend}${bodyHtml}</div>
    </div></div>`;
  document.documentElement.classList.add("modal-open");
  document.body.classList.add("modal-open");
  const backdrop = $("[data-backdrop]", root);
  backdrop.addEventListener("mousedown", (e) => { if (e.target === backdrop) requestCloseModal(); });
  $("[data-close]", root).addEventListener("click", requestCloseModal);
  const onKey = (e) => {
    const discard = $("[data-discard-confirm]", root);
    if (e.key === "Escape") {
      e.preventDefault();
      if (discard) { discard.remove(); const first = modalFocusable($(".modal", root))[0]; if (first) first.focus({ preventScroll: true }); }
      else requestCloseModal();
      return;
    }
    if (e.key !== "Tab") return;
    const scope = discard || $(".modal", root);
    const items = modalFocusable(scope);
    if (!items.length) return;
    const first = items[0], last = items[items.length - 1];
    if (e.shiftKey && (document.activeElement === first || !scope.contains(document.activeElement))) {
      e.preventDefault(); last.focus({ preventScroll: true });
    } else if (!e.shiftKey && (document.activeElement === last || !scope.contains(document.activeElement))) {
      e.preventDefault(); first.focus({ preventScroll: true });
    }
  };
  document.addEventListener("keydown", onKey);
  modalCleanup = () => document.removeEventListener("keydown", onKey);
  bindMasks(root);
  refreshModalSnapshot();
  const initial = (opts.initialFocus && $(opts.initialFocus, root))
    || $("[data-autofocus]", root)
    || $("input:not([type=hidden]):not([type=file]),select,textarea", root)
    || $(".modal-actions .btn-gold, .modal-actions .btn", root)
    || $("[data-close]", root);
  if (initial) setTimeout(() => { if (initial.isConnected) initial.focus({ preventScroll: true }); }, 60);
  return root;
}
function closeModal(keepReturnFocus, opts) {
  cancelActiveDocRecorder(); /* microfone nunca fica aberto */
  const hook = modalCloseHook;
  modalCloseHook = null;
  $("#modal-root").innerHTML = "";
  document.documentElement.classList.remove("modal-open");
  document.body.classList.remove("modal-open");
  if (modalCleanup) { modalCleanup(); modalCleanup = null; }
  modalInitialSnapshot = null;
  if (!keepReturnFocus) {
    const target = modalReturnFocus;
    modalReturnFocus = null;
    if (target && target.isConnected && typeof target.focus === "function")
      target.focus({ preventScroll: true });
  }
  if (hook && !(opts && opts.skipHook)) hook();
}
function bindMasks(root) {
  $$("input[data-mask=money], input[data-mask=money-signed]", root).forEach((inp) => {
    inp.setAttribute("inputmode", "numeric");
    const signed = inp.dataset.mask === "money-signed";
    inp.addEventListener("input", () => { inp.value = maskMoneyValue(inp.value, signed); });
    inp.addEventListener("focus", () => inp.select());
  });
  $$("input[data-mask=cpf]", root).forEach((inp) => {
    inp.setAttribute("inputmode", "numeric");
    inp.addEventListener("input", () => { inp.value = maskCpf(inp.value); });
  });
  $$("input[data-mask=phone]", root).forEach((inp) => {
    inp.setAttribute("inputmode", "tel");
    inp.addEventListener("input", () => { inp.value = maskPhone(inp.value); });
  });
}
function field(label, inner, opts) {
  opts = opts || {};
  return `<div class="field ${opts.full ? "full" : ""} ${opts.money ? "money" : ""} ${opts.className || ""}">
    <label for="${opts.id || ""}">${esc(label)}${opts.required ? ` <span class="req" aria-hidden="true">*</span><span class="sr-only" style="position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap"> (obrigatório)</span>` : ""}</label>${inner}
    ${opts.help ? `<span class="help"${opts.helpId ? ` id="${esc(opts.helpId)}"` : ""}>${esc(opts.help)}</span>` : ""}</div>`;
}
const textIn = (id, val, ph, extra) => `<input id="${id}" name="${id}" value="${esc(val || "")}" placeholder="${esc(ph || "")}" ${extra || ""}>`;
const moneyIn = (id, val, opts) => `<input id="${id}" name="${id}" data-mask="money${opts && opts.signed ? "-signed" : ""}" value="${esc(moneyInputValue(val))}" placeholder="0,00" autocomplete="off">`;
const dateIn = (id, val) => `<input id="${id}" name="${id}" type="date" value="${esc(val ? String(val).slice(0, 10) : "")}">`;
const selectIn = (id, options) => `<select id="${id}" name="${id}">${options}</select>`;
function formErrorHtml(e) {
  if (e && e.missing && e.missing.length)
    return `<div class="missing-box" role="alert"><strong>Para finalizar, ainda ${e.missing.length === 1 ? "falta" : "faltam"}:</strong>
      <ul>${e.missing.map((m) => `<li>${esc(m)}</li>`).join("")}</ul>
      <p style="margin:8px 0 0">Complete os itens acima e tente de novo. Nada foi perdido.</p></div>`;
  return `<div class="error-box" role="alert">${esc(userErrorMessage(e))}</div>`;
}
/* Envia formulário do modal: fn(dados) faz a chamada; sucesso fecha, recarrega e avisa. */
function wireForm(formId, collect, submit, successMsg) {
  const form = $("#" + formId);
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const btn = $("[type=submit]", form);
    const errBox = $("#form-error", form);
    const btnLabel = btn ? btn.innerHTML : "";
    if (btn) { btn.disabled = true; btn.setAttribute("aria-busy", "true"); btn.textContent = "Salvando…"; }
    if (errBox) errBox.innerHTML = "";
    let submitted = false;
    try {
      await submit(collect(form));
      submitted = true;
      closeModal();
      await refresh(true);
      toast(successMsg);
    } catch (e) {
      if (submitted) {
        toast(successMsg + " (A tela não recarregou; atualize a página para ver.)", true);
        return;
      }
      if (e && e.status === 401) { endLocalSession(); return; }
      if (errBox) {
        errBox.innerHTML = formErrorHtml(e);
        if (e && e.focusEl && e.focusEl.isConnected) {
          e.focusEl.scrollIntoView({ block: "center", behavior: "smooth" });
          e.focusEl.focus({ preventScroll: true });
        } else errBox.scrollIntoView({ block: "nearest", behavior: "smooth" });
      } else toast(userErrorMessage(e), true);
      if (btn) { btn.disabled = false; btn.removeAttribute("aria-busy"); btn.innerHTML = btnLabel; }
    }
  });
}
const val = (form, id) => { const el = $("#" + id, form); return el ? el.value.trim() : ""; };
const moneyVal = (form, id) => parseMoney(val(form, id));
function confirmModal(title, text, confirmLabel, onConfirm, opts) {
  const destructive = !!(opts && opts.destructive);
  const root = openModal(title, "", `<p style="line-height:1.55;margin:0">${esc(text)}</p>
    <div id="form-error" style="margin-top:14px"></div>
    <div class="modal-actions"><button class="btn btn-ghost" data-close2>Cancelar</button>
    <button class="btn ${destructive ? "btn-danger-solid" : "btn-gold"}" id="confirm-yes">${esc(confirmLabel)}</button></div>`,
    { initialFocus: destructive ? "[data-close2]" : "#confirm-yes" });
  $("[data-close2]", root).addEventListener("click", requestCloseModal);
  $("#confirm-yes", root).addEventListener("click", async (e) => {
    const btn = e.currentTarget, label = btn.innerHTML;
    btn.disabled = true; btn.setAttribute("aria-busy", "true"); btn.textContent = "Aguarde…";
    let confirmed = false;
    try { await onConfirm(); confirmed = true; closeModal(); await refresh(true); }
    catch (err) {
      if (confirmed) { toast("Feito. A tela não recarregou; atualize a página para ver.", true); return; }
      if (err && err.status === 401) { endLocalSession(); return; }
      $("#form-error", root).innerHTML = formErrorHtml(err);
      btn.disabled = false; btn.removeAttribute("aria-busy"); btn.innerHTML = label;
    }
  });
}
/* Foto/logo: reduz no navegador e guarda como data URL pequeno. */
function readPhotoFile(file, cb, isCurrent) {
  const stillCurrent = () => !isCurrent || isCurrent();
  if (!file) return cb(null);
  if (!["image/jpeg", "image/png", "image/webp"].includes(file.type)) {
    if (stillCurrent()) toast("Foto inválida. Envie uma imagem JPG, PNG ou WebP.", true);
    return cb(null);
  }
  if (file.size > 15 * 1024 * 1024) {
    if (stillCurrent()) toast("Foto muito grande. Escolha uma imagem de até 15 MB.", true);
    return cb(null);
  }
  const reader = new FileReader();
  reader.onload = () => {
    const img = new Image();
    img.onload = () => {
      const max = 512, scale = Math.min(1, max / Math.max(img.width, img.height));
      const canvas = document.createElement("canvas");
      canvas.width = Math.max(1, Math.round(img.width * scale));
      canvas.height = Math.max(1, Math.round(img.height * scale));
      const ctx = canvas.getContext("2d");
      ctx.fillStyle = "#0b1e3a";
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
      cb(canvas.toDataURL("image/jpeg", 0.85));
    };
    img.onerror = () => { if (stillCurrent()) toast("Não consegui ler essa imagem. Tente outra foto.", true); cb(null); };
    img.src = reader.result;
  };
  reader.onerror = () => { if (stillCurrent()) toast("Não consegui ler essa imagem. Tente outra foto.", true); cb(null); };
  reader.readAsDataURL(file);
}

/* ============================================================
   LEADS
   ============================================================ */
function viewLeads() {
  const d = D();
  let leads = d.leads || [];
  const q = normalizeText(S.leadSearch.trim());
  const qDigits = onlyDigits(S.leadSearch);
  if (q) leads = leads.filter((l) =>
    normalizeText([l.name, l.email, maskPhone(l.phone), maskCpf(l.cpf), l.referredByName || ""].join(" ")).includes(q) ||
    (qDigits && (onlyDigits(l.phone).includes(qDigits) || onlyDigits(l.cpf).includes(qDigits))));
  if (S.leadStage) leads = leads.filter((l) => l.stage === S.leadStage);
  if (S.leadSegment) leads = leads.filter((l) => l.segment === S.leadSegment);
  if (S.leadSeller) leads = leads.filter((l) => l.sellerId === S.leadSeller);
  if (S.leadSource) leads = leads.filter((l) => referralOfLead(l).source === S.leadSource);
  const prePendingLeadIds = new Set((d.sales || []).filter((s) => s.preCheckPending).map((s) => s.leadId));
  return `
  <h2 class="section-title" style="margin-top:2px">Clientes e interessados <span class="badge badge-royal">${fmtNum((d.leads || []).length)}</span></h2>
  <div class="toolbar">
    <div class="search">${icon("busca")}<input id="lead-search" type="search" placeholder="Buscar por nome, telefone, e-mail ou CPF…" value="${esc(S.leadSearch)}" aria-label="Buscar leads"></div>
    <select class="select-pill" id="lead-stage" aria-label="Filtrar por etapa">${optionsHtml(STAGES, S.leadStage, "Todas as etapas")}</select>
    <select class="select-pill" id="lead-segment" aria-label="Filtrar por segmento">${optionsHtml(SEGMENTS, S.leadSegment, "Todos os segmentos")}</select>
    ${d.sellers.length ? `<select class="select-pill" id="lead-seller" aria-label="Filtrar por vendedor">${sellerOptions(S.leadSeller, "Todos os vendedores")}</select>` : ""}
    <select class="select-pill" id="lead-source" aria-label="Filtrar por captação">${optionsHtml(SOURCES, S.leadSource, "Todas as captações")}</select>
    <span class="spacer"></span>
    ${canWrite() ? `<button class="btn btn-gold" data-action="new-lead">Novo lead</button>` : ""}
  </div>
  ${leads.length ? `<div class="grid grid-2 leads-grid">${pagedSlice("leads", [S.leadSearch, S.leadStage, S.leadSegment, S.leadSeller, S.leadSource].join("|"), leads).map((l) => leadCardHtml(l, prePendingLeadIds.has(l.id))).join("")}</div>${showMoreHtml("leads", leads.length)}`
    : (d.leads || []).length
      ? emptyState("Nenhum lead com esses filtros", "Ajuste a busca ou limpe os filtros para ver os demais leads.", "busca",
          `<button class="btn btn-gold btn-sm" data-action="clear-lead-filters">Limpar filtros</button>`)
      : emptyState("Nenhum lead cadastrado ainda", canWrite() ? "Cadastre o primeiro cliente. O CRM começa vazio, sem dados inventados — tudo aqui é da sua operação real." : "Ainda não há leads cadastrados. O administrativo acompanha os cadastros por aqui, em leitura; quem cadastra são os vendedores e o gestor.", "leads",
          canWrite() ? ctaAction("new-lead", "+ Novo lead") : "")}`;
}
function leadCardHtml(l, prePending) {
  const adm = l.administradoraId ? admById(l.administradoraId) : null;
  const activityCount = dataIndex().activityCount.get(l.id) || 0;
  const missingDocs = missingRequiredDocs(l.id);
  const msg = `Olá, ${String(l.name || "").split(" ")[0]}! Aqui é da SS Capital Prime. Podemos conversar sobre o seu consórcio?`;
  return `<article class="record lead-record">
    <div class="lead-line lead-line-main">${avatarHtml({ name: l.name })}
      <div class="who"><strong title="${esc(l.name)}">${esc(l.name)}</strong>
        <small>${esc(maskPhone(l.phone) || "sem telefone")}${l.email ? " · " + esc(l.email) : ""}</small></div>
    <div class="record-meta">
      <span class="badge badge-royal">${esc(SEGMENTS[l.segment] || l.segment || "Segmento a definir")}</span>
      ${l.maritalStatus && MARITAL[l.maritalStatus] ? `<span class="badge badge-gray">${esc(MARITAL[l.maritalStatus])}</span>` : ""}
      ${referralOfLead(l).source === "indicacao" ? referralBadgeHtml(referralOfLead(l)) : (l.source ? `<span class="badge badge-gray">Captação: ${esc(SOURCES[l.source] || l.source)}</span>` : "")}
      ${l.sellerId ? `<span class="badge badge-gray">Vendedor: ${esc(sellerName(l.sellerId))}</span>` : `<span class="badge badge-warn">Sem vendedor</span>`}
      ${isGestor() && Array.isArray(l.sellerHistory) && l.sellerHistory.length ? `<span class="badge badge-dark" title="Redistribuído por ${esc(l.sellerHistory[l.sellerHistory.length - 1].byName || "gestor")} em ${esc(fmtDate(String(l.sellerHistory[l.sellerHistory.length - 1].at || "").slice(0, 10)))}">Veio de ${esc(l.sellerHistory[l.sellerHistory.length - 1].fromSellerName || sellerName(l.sellerHistory[l.sellerHistory.length - 1].fromSellerId))}</span>` : ""}
      ${adm ? `<span class="badge badge-gray">${esc(adm.name)}</span>` : ""}
      ${l.group || l.quota ? `<span class="badge badge-dark">Grupo ${esc(l.group || "—")} · Cota ${esc(l.quota || "—")}</span>` : ""}
      ${prePending ? `<span class="badge badge-warn">⚠ Pré-checagem pendente</span>` : ""}
      ${missingDocs.length
        ? `<span class="badge badge-bad">Documentos ${fmtNum(4 - missingDocs.length)}/4</span>`
        : `<span class="badge badge-ok">✓ Documentos 4/4</span>`}
      ${l.nextContact ? `<span class="badge badge-gray">Retorno: ${fmtDate(l.nextContact)}</span>` : ""}
      <span class="badge badge-gray">${icon("atividades")} ${plural(activityCount, "atividade", "atividades")}</span>
    </div>
      ${l.credit ? `<span class="money-big lead-credit" title="Crédito desejado: ${fmtMoney(l.credit)}"><small class="lead-credit-label">Crédito desejado</small> ${fmtMoney(l.credit)}</span>` : ""}
    </div>
    ${l.notes ? `<p class="small muted lead-notes" title="${esc(l.notes)}">${esc(l.notes)}</p>` : ""}
    <div class="record-actions lead-line lead-line-actions">
      ${canWrite() ? `<label class="small muted" for="stage-${esc(l.id)}">Etapa:</label>
      <select class="stage-select" id="stage-${esc(l.id)}" data-stage-for="${esc(l.id)}" aria-label="Etapa de ${esc(l.name)}">
        ${optionsHtml(STAGES, l.stage)}</select>`
        : `<span class="badge badge-royal">Etapa: ${esc(STAGES[l.stage] || l.stage)}</span>`}
      <span class="spacer"></span>
      ${l.phone ? `<a class="btn btn-wa btn-sm" href="${esc(waLink(l.phone, msg))}" target="_blank" rel="noopener">WhatsApp</a>` : ""}
      <button class="btn btn-royal btn-sm" data-action="lead-activities" data-id="${esc(l.id)}">Atividades</button>
      <button class="btn btn-royal btn-sm" data-action="docs-lead" data-id="${esc(l.id)}">Documentos</button>
      <button class="btn btn-royal btn-sm" data-action="ficha-lead" data-id="${esc(l.id)}">Ficha cadastral</button>
      ${canWrite() ? `<button class="btn btn-ghost btn-sm" data-action="survey-for-lead" data-id="${esc(l.id)}">Levantamento</button>
      <button class="btn btn-ghost btn-sm" data-action="sale-for-lead" data-id="${esc(l.id)}">Fechamento ganho</button>
      <button class="btn btn-ghost btn-sm" data-action="edit-lead" data-id="${esc(l.id)}">Editar</button>` : ""}
      ${isGestor() ? `<button class="btn btn-danger btn-sm" data-action="delete-lead" data-id="${esc(l.id)}">Excluir</button>` : ""}
    </div>
  </article>`;
}
function leadFormModal(lead) {
  const l = lead || {};
  const spouse = l.spouse || {};
  const root = openModal(lead ? "Editar lead" : "Novo lead",
    "Dados do cliente. Se for casado(a) ou estiver em união estável, os dados do cônjuge aparecem automaticamente.",
    `<form id="lead-form" novalidate><div class="form-grid">
      ${field("Nome completo", textIn("lf-name", l.name, "Nome e sobrenome"), { id: "lf-name", required: true })}
      ${field("Telefone / WhatsApp", `<input id="lf-phone" data-mask="phone" value="${esc(maskPhone(l.phone))}" placeholder="(94) 99999-9999">`, { id: "lf-phone", required: true })}
      ${field("E-mail", `<input id="lf-email" type="email" value="${esc(l.email || "")}" placeholder="cliente@email.com">`, { id: "lf-email" })}
      ${field("CPF", `<input id="lf-cpf" data-mask="cpf" value="${esc(maskCpf(l.cpf))}" placeholder="000.000.000-00">`, { id: "lf-cpf" })}
      ${field("Data de nascimento", dateIn("lf-birth", l.birthDate), { id: "lf-birth", help: "Opcional. Com a data preenchida, o CRM lembra do aniversário do cliente quando estiver pertinho." })}
      ${field("Estado civil", selectIn("lf-marital", optionsHtml(MARITAL, l.maritalStatus || "solteiro")), { id: "lf-marital" })}
      ${field("Segmento", selectIn("lf-segment", optionsHtml(SEGMENTS, l.segment || "veiculos")), { id: "lf-segment" })}
      ${field("Crédito desejado (R$)", moneyIn("lf-credit", l.credit), { id: "lf-credit", money: true, help: "Digite só os números: vira 300.000,00 automaticamente." })}
      ${field("Captação", selectIn("lf-source", optionsHtml(SOURCES, l.source || "captacao_propria")), { id: "lf-source", help: "Cliente chegou na loja sem falar com ninguém? Marque Plantão de vendas (é de quem tá na vez). Veio por indicação? Marque Indicação e quem indicou." })}
      <div id="lf-referral-fields" style="display:none;grid-column:1/-1"><div class="form-grid">
        ${field("Indicado por (cliente cadastrado)", selectIn("lf-referred-lead", referrerOptions(l.referredByLeadId || "", l.id || "")), { id: "lf-referred-lead", help: "Se quem indicou já é cliente, selecione aqui." })}
        ${field("Indicado por (nome)", textIn("lf-referred-name", l.referredByName, "Nome de quem indicou"), { id: "lf-referred-name", help: "Ou escreva o nome de quem indicou." })}
      </div></div>
      ${field("Etapa", selectIn("lf-stage", optionsHtml(STAGES, l.stage || "novo")), { id: "lf-stage" })}
      ${field("Vendedor responsável", selectIn("lf-seller", sellerOptions(l.sellerId || (S.user.sellerId || ""), "Selecione o vendedor", true)), { id: "lf-seller" })}
      ${field("Administradora", selectIn("lf-adm", admOptions(l.administradoraId)), { id: "lf-adm" })}
      ${field("Próximo retorno", dateIn("lf-next", l.nextContact), { id: "lf-next" })}
      ${field("Grupo", textIn("lf-group", l.group, "Ex.: 1234"), { id: "lf-group" })}
      ${field("Cota", textIn("lf-quota", l.quota, "Ex.: 056"), { id: "lf-quota" })}
      <div class="form-section" id="spouse-title" style="display:none">Dados do cônjuge</div>
      <div id="spouse-fields" style="display:none;grid-column:1/-1"><div class="form-grid">
        ${field("Nome do cônjuge", textIn("lf-sp-name", spouse.name, "Nome completo"), { id: "lf-sp-name" })}
        ${field("Telefone do cônjuge", `<input id="lf-sp-phone" data-mask="phone" value="${esc(maskPhone(spouse.phone))}" placeholder="(94) 99999-9999">`, { id: "lf-sp-phone" })}
        ${field("E-mail do cônjuge", `<input id="lf-sp-email" type="email" value="${esc(spouse.email || "")}" placeholder="conjuge@email.com">`, { id: "lf-sp-email" })}
        ${field("CPF do cônjuge", `<input id="lf-sp-cpf" data-mask="cpf" value="${esc(maskCpf(spouse.cpf))}" placeholder="000.000.000-00">`, { id: "lf-sp-cpf" })}
      </div></div>
      ${field("Observações", `<textarea id="lf-notes" placeholder="O que o cliente quer, prazos, combinados…">${esc(l.notes || "")}</textarea>`, { id: "lf-notes", full: true })}
    </div>
    <div id="form-error" style="margin-top:16px"></div>
    <div class="modal-actions"><button type="button" class="btn btn-ghost" data-cancel>Cancelar</button>
    <button type="submit" class="btn btn-gold">${lead ? "Salvar alterações" : "Cadastrar lead"}</button></div></form>`, { wide: true });
  const marital = $("#lf-marital", root);
  const toggleSpouse = () => {
    const show = marital.value === "casado" || marital.value === "uniao_estavel";
    $("#spouse-fields", root).style.display = show ? "" : "none";
    $("#spouse-title", root).style.display = show ? "" : "none";
  };
  marital.addEventListener("change", toggleSpouse); toggleSpouse();
  const sourceSel = $("#lf-source", root);
  const toggleReferral = () => {
    $("#lf-referral-fields", root).style.display = sourceSel.value === "indicacao" ? "" : "none";
  };
  sourceSel.addEventListener("change", toggleReferral); toggleReferral();
  $("#lf-referred-lead", root).addEventListener("change", (e) => {
    const who = leadById(e.target.value);
    if (who) $("#lf-referred-name", root).value = who.name;
  });
  $("[data-cancel]", root).addEventListener("click", requestCloseModal);
  wireForm("lead-form", (form) => {
    const married = ["casado", "uniao_estavel"].includes(val(form, "lf-marital"));
    return {
      name: val(form, "lf-name"), phone: onlyDigits(val(form, "lf-phone")), email: val(form, "lf-email"),
      cpf: onlyDigits(val(form, "lf-cpf")), birthDate: val(form, "lf-birth") || "",
      maritalStatus: val(form, "lf-marital"),
      /* RG/nascimento do cônjuge vivem na ficha: reenvia o que já
         estava gravado p/ editar o lead não apagar esses dados. */
      spouse: married ? { name: val(form, "lf-sp-name"), phone: onlyDigits(val(form, "lf-sp-phone")), email: val(form, "lf-sp-email"), cpf: onlyDigits(val(form, "lf-sp-cpf")), rg: spouse.rg || "", birthDate: spouse.birthDate || "" } : null,
      segment: val(form, "lf-segment"), credit: moneyVal(form, "lf-credit"), source: val(form, "lf-source"),
      referredByLeadId: val(form, "lf-source") === "indicacao" ? (val(form, "lf-referred-lead") || null) : null,
      referredByName: val(form, "lf-source") === "indicacao" ? val(form, "lf-referred-name") : "",
      stage: val(form, "lf-stage"), sellerId: val(form, "lf-seller") || null,
      administradoraId: val(form, "lf-adm") || null, group: val(form, "lf-group"), quota: val(form, "lf-quota"),
      nextContact: val(form, "lf-next") || null, notes: val(form, "lf-notes")
    };
  }, (data) => lead ? put("/api/leads/" + lead.id, data) : post("/api/leads", data),
  lead ? "Lead atualizado." : "Lead cadastrado.");
}

/* ============================================================
   RETORNOS
   ============================================================ */
/* Lembretes de relacionamento (pedido do Flavio, 2026-12-19):
   aniversário do cliente pertinho (hoje até 7 dias) e Dia das
   Mães/Pais, com mensagem pronta de WhatsApp — sem vender nada na
   mensagem; o texto abre editável no WhatsApp antes de enviar.
   Quem calcula e filtra pela carteira é o servidor (d.reminders). */
const firstNameOf = (name) => String(name || "").trim().split(/\s+/)[0] || "";
function birthdayMessageHtml(b) {
  const first = firstNameOf(b.name);
  return b.daysUntil === 0
    ? `Olá, ${first}! Aqui é da SS Capital Prime. Passando para te desejar um feliz aniversário! Que Deus abençoe seu novo ano com muita saúde, paz e conquistas. Conte com a gente sempre. 🎉`
    : `Olá, ${first}! Aqui é da SS Capital Prime. Seu aniversário está chegando (${fmtDate(b.date).slice(0, 5)}) e já queremos te desejar um feliz aniversário, com muita saúde, paz e conquistas. Que Deus abençoe seu novo ano! 🎉`;
}
function commemorativeMessage(item, lead) {
  const first = firstNameOf(lead && lead.name);
  return item.key === "dia_das_maes"
    ? `Olá, ${first}! Aqui é da SS Capital Prime. Neste Dia das Mães, queremos homenagear todas as mães e agradecer pela confiança. Que Deus abençoe você e sua família! 🌷`
    : `Olá, ${first}! Aqui é da SS Capital Prime. Neste Dia dos Pais, queremos homenagear todos os pais e agradecer pela confiança. Que Deus abençoe você e sua família! 🙏`;
}
function birthdayCardHtml(b) {
  const turning = b.year - Number(String(b.birthDate).slice(0, 4));
  return `<article class="record">
    <div class="record-head">${avatarHtml({ name: b.name }, "md")}
      <div class="who"><strong>🎂 ${esc(b.name)}</strong>
      <small>${esc(maskPhone(b.phone) || "sem telefone")}${b.sellerName ? " · " + esc(b.sellerName) : ""} · aniversário ${esc(fmtDate(b.date).slice(0, 5))}${turning > 0 ? " · faz " + fmtNum(turning) + " anos" : ""}</small></div>
      <span class="badge ${b.daysUntil === 0 ? "badge-warn" : "badge-royal"}">${esc(b.when)} · ${esc(fmtDate(b.date))}</span>
    </div>
    <div class="record-actions">
      ${b.phone ? `<a class="btn btn-wa btn-sm" href="${esc(waLink(b.phone, birthdayMessageHtml(b)))}" target="_blank" rel="noopener">Parabenizar no WhatsApp</a>` : `<span class="small muted">Sem telefone cadastrado para parabenizar.</span>`}
      ${b.greeted
        ? `<span class="badge badge-ok">✓ Já parabenizado${b.greeted.byName ? " por " + esc(b.greeted.byName) : ""}${b.greeted.at ? " em " + esc(fmtDateTime(b.greeted.at)) : ""}</span>`
        : canWrite() ? `<button class="btn btn-royal btn-sm" data-action="birthday-greeted" data-id="${esc(b.leadId)}">✓ Já parabenizei</button>` : ""}
    </div>
  </article>`;
}
function commemorativeCardHtml(item) {
  const clients = (D().leads || [])
    .filter((l) => l.stage !== "fechado_perdido" && l.phone)
    .slice().sort((a, b) => String(a.name).localeCompare(String(b.name), "pt-BR"));
  const key = "lembrete-" + item.key;
  return `<article class="record">
    <div class="record-head">
      <div class="who"><strong>${item.key === "dia_das_maes" ? "🌷" : "🙏"} ${esc(item.label)}</strong>
      <small>${esc(fmtDate(item.date))} · mensagem pronta, sem presumir que todo cliente é ${item.key === "dia_das_maes" ? "mãe" : "pai"} — escolha quem parabenizar e edite no WhatsApp antes de enviar.</small></div>
      <span class="badge ${item.daysUntil === 0 ? "badge-warn" : "badge-royal"}">${esc(item.when)} · ${esc(fmtDate(item.date))}</span>
    </div>
    <p class="reminder-message">${esc(commemorativeMessage(item, { name: "Cliente" }))}</p>
    ${clients.length ? `<details class="reminder-clients">
      <summary>Escolher cliente para parabenizar (${fmtNum(clients.length)})</summary>
      ${pagedSlice(key, item.date, clients).map((l) => `<div class="reminder-client-row">
        <span><strong>${esc(l.name)}</strong>${l.sellerId ? `<small class="muted"> · ${esc(sellerName(l.sellerId))}</small>` : ""}</span>
        <a class="btn btn-wa btn-sm" href="${esc(waLink(l.phone, commemorativeMessage(item, l)))}" target="_blank" rel="noopener">WhatsApp</a>
      </div>`).join("")}
      ${showMoreHtml(key, clients.length)}
    </details>` : `<p class="small muted" style="margin:10px 0 0">Nenhum cliente com telefone cadastrado para parabenizar.</p>`}
  </article>`;
}
function remindersHtml() {
  const rem = D().reminders || { birthdays: [], commemorative: [] };
  const pending = rem.birthdays.filter((b) => !b.greeted).length + rem.commemorative.length;
  const withoutBirthDate = (D().leads || [])
    .filter((l) => l.stage !== "fechado_perdido" && !l.birthDate).length;
  return `
  <h2 class="section-title" style="margin-top:2px">🎂 Aniversários e datas comemorativas <span class="badge badge-gold">${fmtNum(pending)}</span></h2>
  <p class="muted small" style="margin:-4px 0 12px 18px">Aniversário do cliente de hoje até 7 dias e Dia das Mães/Pais pertinho, com mensagem pronta de WhatsApp. Cliente lembrado é cliente que indica.</p>
  ${rem.birthdays.length || rem.commemorative.length
    ? `<div class="grid grid-2">${rem.birthdays.map(birthdayCardHtml).join("")}${rem.commemorative.map(commemorativeCardHtml).join("")}</div>`
    : `<p class="muted small" style="margin:-6px 0 4px 18px">Nenhum aniversário nem data comemorativa nos próximos 7 dias.</p>`}
  ${withoutBirthDate ? `<p class="muted small" style="margin:10px 0 4px 18px">${plural(withoutBirthDate, "cliente ainda está", "clientes ainda estão")} sem data de nascimento no cadastro e não ${withoutBirthDate === 1 ? "entra" : "entram"} no lembrete. Preencha no cadastro do lead ou na ficha cadastral.</p>` : ""}`;
}
/* Resumo compacto no Painel: só aparece quando há aniversário
   pendente de parabéns ou data comemorativa pertinho. */
function remindersSummaryHtml() {
  const rem = D().reminders || { birthdays: [], commemorative: [] };
  const pendingBirthdays = rem.birthdays.filter((b) => !b.greeted);
  if (!pendingBirthdays.length && !rem.commemorative.length) return "";
  const lines = [
    ...pendingBirthdays.slice(0, 5).map((b) =>
      `<div class="reminder-summary-row"><span>🎂 <strong>${esc(b.name)}</strong> — aniversário ${esc(b.when)} (${esc(fmtDate(b.date).slice(0, 5))})${b.sellerName ? " · " + esc(b.sellerName) : ""}</span>
      ${b.phone ? `<a class="btn btn-wa btn-sm" href="${esc(waLink(b.phone, birthdayMessageHtml(b)))}" target="_blank" rel="noopener">Parabenizar</a>` : ""}</div>`),
    ...rem.commemorative.map((item) =>
      `<div class="reminder-summary-row"><span>${item.key === "dia_das_maes" ? "🌷" : "🙏"} <strong>${esc(item.label)}</strong> — ${esc(item.when)} (${esc(fmtDate(item.date))})</span></div>`),
  ];
  const extra = pendingBirthdays.length > 5
    ? `<p class="small muted" style="margin:8px 0 0">E mais ${plural(pendingBirthdays.length - 5, "aniversariante", "aniversariantes")} nos próximos 7 dias.</p>` : "";
  return `<section class="card" style="margin-top:16px">
    <h3>🎂 Aniversários e datas comemorativas</h3>
    <p class="hint">Cliente lembrado no dia certo vira cliente que indica. Mensagem pronta, editável no WhatsApp antes de enviar.</p>
    ${lines.join("")}${extra}
    <button class="btn btn-royal btn-sm" style="margin-top:12px" data-action="tab" data-tab="retornos">Ver lembretes</button>
  </section>`;
}
/* Notificação de ultrapassagem no ranking (pedido do Flavio,
   2026-12-19): quem perdeu o Top 1 ou saiu/foi passado no Top 3
   vê o aviso no Painel, com o valor que falta p/ voltar. Vendedor
   só vê as dele e marca como lida; gestor vê o histórico de quem
   foi avisado. Quem calcula é o servidor (d.rankNotifications). */
function rankNotificationsHtml() {
  const list = D().rankNotifications || [];
  if (!list.length) return "";
  const mySellerId = S.user && S.user.sellerId;
  const unread = list.filter((n) => !n.readAt);
  const mineUnread = unread.filter((n) => n.sellerId === mySellerId);
  const rowHtml = (n) => `<div class="rank-notification-row${n.readAt ? " is-read" : ""}">
      <span>${isGestor() ? `<strong>${esc(sellerName(n.sellerId))}</strong> — ` : ""}${esc(n.message)}
      <small class="muted"> · ${esc(fmtDateTime(n.createdAt))}${n.readAt ? " · lida" : ""}</small></span>
      ${!n.readAt && n.sellerId === mySellerId
        ? `<button class="btn btn-royal btn-sm" data-action="rank-notification-read" data-id="${esc(n.id)}">Entendi, bora vender</button>` : ""}
    </div>`;
  const visible = isGestor() ? list.slice(0, 10) : list.slice(0, 5);
  return `<section class="card rank-notifications" style="margin-top:16px" aria-label="Notificações de ultrapassagem no ranking">
    <h3>🏎️ Ultrapassagem no ranking ${unread.length ? `<span class="badge badge-warn">${fmtNum(unread.length)} ${unread.length === 1 ? "nova" : "novas"}</span>` : ""}</h3>
    <p class="hint">${isGestor()
      ? "Quem foi ultrapassado no pódio do ciclo e já foi avisado aqui dentro do CRM."
      : "Você foi ultrapassado no pódio do ciclo. Vende mais e retoma teu lugar!"}</p>
    ${visible.map(rowHtml).join("")}
    ${mineUnread.length > 1
      ? `<button class="btn btn-ghost btn-sm" style="margin-top:10px" data-action="rank-notification-read-all">Marcar todas como lidas</button>` : ""}
  </section>`;
}
function viewRetornos() {
  const d = D(), fu = d.followUps || { overdue: [], today: [], next7: [], noDate: [] };
  const groups = [
    ["Atrasados", fu.overdue, "badge-bad", "Esses clientes já passaram da data combinada. Retome hoje!"],
    ["Para hoje", fu.today, "badge-warn", "Retornos combinados para hoje."],
    ["Próximos 7 dias", fu.next7, "badge-royal", "O que vem pela frente nesta semana."],
    ["Sem data de retorno", fu.noDate, "badge-gray", "Leads em aberto sem próximo contato agendado."]
  ];
  const reminders = remindersHtml();
  if (!groups.some((g) => g[1].length))
    return reminders + emptyState("Nenhum retorno pendente", canWrite() ? "Quando um lead tiver data de próximo contato, ele aparece aqui organizado por urgência. Agende o retorno no cadastro do lead." : "Quando um lead tiver data de próximo contato, ele aparece aqui organizado por urgência. O administrativo acompanha em leitura; quem agenda e faz os retornos são os vendedores.", "retornos", ctaTab("leads", "Ver os leads"));
  return reminders + groups.map(([title, ids, badge, hint]) => `
    <h2 class="section-title">${esc(title)} <span class="badge ${badge}">${fmtNum(ids.length)}</span></h2>
    ${ids.length ? `<p class="muted small" style="margin:-4px 0 12px 18px">${esc(hint)}</p>
    <div class="grid grid-2">${pagedSlice("retornos-" + title, title, ids).map((id) => leadById(id)).filter(Boolean).map(followUpCardHtml).join("")}</div>${showMoreHtml("retornos-" + title, ids.length)}`
      : `<p class="muted small" style="margin:-6px 0 4px 18px">Nenhum lead neste grupo agora.</p>`}`).join("");
}
function followUpCardHtml(l) {
  const due = relativeDue(l.nextContact);
  const msg = `Olá, ${String(l.name || "").split(" ")[0]}! Aqui é da SS Capital Prime, retomando nosso contato sobre o consórcio. Podemos conversar rapidinho hoje?`;
  return `<article class="record">
    <div class="record-head">${avatarHtml({ name: l.name }, "md")}
      <div class="who"><strong>${esc(l.name)}</strong>
      <small>${esc(maskPhone(l.phone) || "sem telefone")} · ${esc(STAGES[l.stage] || l.stage)}${l.sellerId ? " · " + esc(sellerName(l.sellerId)) : ""}</small></div>
      <span class="badge ${due.cls}">${esc(due.label)}</span>
    </div>
    <div class="record-meta">
      <span class="badge badge-gray">${esc(SEGMENTS[l.segment] || "")}</span>
      ${l.credit ? `<span class="badge badge-gold">Crédito desejado ${fmtMoney(l.credit)}</span>` : ""}
    </div>
    <div class="record-actions">
      ${l.phone ? `<a class="btn btn-wa btn-sm" href="${esc(waLink(l.phone, msg))}" target="_blank" rel="noopener">Retomar no WhatsApp</a>` : ""}
      <button class="btn btn-royal btn-sm" data-action="lead-activities" data-id="${esc(l.id)}">Atividades</button>
      ${canWrite() ? `<button class="btn btn-royal btn-sm" data-action="followup-done" data-id="${esc(l.id)}">✓ Retorno feito</button>
      <span class="small muted">Adiar:</span>
      ${[1, 3, 7, 30].map((days) => `<button class="btn btn-ghost btn-sm" data-action="followup-postpone" data-id="${esc(l.id)}" data-days="${days}">+${days} ${days === 1 ? "dia" : "dias"}</button>`).join("")}` : ""}
    </div>
  </article>`;
}
function followUpDoneModal(lead) {
  const root = openModal("Retorno feito", "Registre o próximo contato com " + lead.name + " (pode deixar em branco se não houver).",
    `<form id="fu-form"><div class="form-grid">
      ${field("Próximo retorno", dateIn("fu-next", ""), { id: "fu-next", full: true })}
    </div><div id="form-error" style="margin-top:14px"></div>
    <div class="modal-actions"><button type="button" class="btn btn-ghost" data-cancel>Cancelar</button>
    <button type="submit" class="btn btn-gold">Salvar retorno</button></div></form>`);
  $("[data-cancel]", root).addEventListener("click", requestCloseModal);
  wireForm("fu-form", (form) => ({ action: "done", nextContact: val(form, "fu-next") || null }),
    (data) => post("/api/leads/" + lead.id + "/followup", data), "Retorno registrado. Bom trabalho!");
}

/* ============================================================
   LEVANTAMENTO DE NECESSIDADE
   ============================================================ */
const WANTS = { casa: "Casa / imóvel", veiculo: "Veículo", pesado: "Veículo pesado", rural: "Crédito rural", investimento: "Investimento", outro: "Outro" };
const YES_NO = { sim: "Sim", nao: "Não" };
function viewLevantamento() {
  const surveys = D().surveys || [];
  const withGuarantor = surveys.filter((x) => x.hasGuarantor === "sim").length;
  const withoutGuarantor = surveys.filter((x) => x.hasGuarantor === "nao").length;
  const withRestriction = surveys.filter((x) => x.restriction).length;
  const withReferral = surveys.filter((x) => x.referralAsked).length;
  return `
  <h2 class="section-title" style="margin-top:2px">Levantamentos de necessidade <span class="badge badge-royal">${fmtNum(surveys.length)}</span></h2>
  <div class="toolbar"><p class="muted" style="margin:0;flex:1 1 300px">Registre o que o cliente quer, quanto pode pagar, a pressa, quem decide — e se tem fiador.</p>
    ${surveys.length ? `<span class="badge badge-ok">${fmtNum(withGuarantor)} com fiador</span>
    <span class="badge badge-warn">${fmtNum(withoutGuarantor)} sem fiador</span>
    ${withRestriction ? `<span class="badge badge-bad">${fmtNum(withRestriction)} com restrição</span>` : ""}
    ${withReferral ? `<span class="badge badge-gold">🤝 ${fmtNum(withReferral)} com indicação pedida</span>` : ""}` : ""}
    ${canWrite() ? `<button class="btn btn-gold" data-action="new-survey">Novo levantamento</button>` : ""}</div>
  ${surveys.length ? `<div class="grid grid-2">${pagedSlice("levantamento", "", surveys).map(surveyCardHtml).join("")}</div>${showMoreHtml("levantamento", surveys.length)}`
    : emptyState("Nenhum levantamento ainda", canWrite() ? "Faça o primeiro levantamento de necessidade para entender o cliente antes da proposta." : "Ainda não há levantamentos registrados. O administrativo acompanha por aqui, em leitura; quem registra são os vendedores e o gestor.", "levantamento",
        canWrite() ? ctaAction("new-survey", "+ Novo levantamento") : "")}`;
}
function surveyCardHtml(s) {
  const lead = s.leadId ? leadById(s.leadId) : null;
  const guarantor = { sim: "Tem fiador", nao: "Sem fiador", nao_sabe: "Não sabe se tem fiador" }[s.hasGuarantor] || "";
  return `<article class="record">
    <div class="record-head"><div class="who"><strong>${esc(lead ? lead.name : "Cliente sem lead vinculado")}</strong>
      <small>${fmtDate(s.createdAt)}${s.sellerId ? " · " + esc(sellerName(s.sellerId)) : ""}</small></div>
      <span class="money-big">${s.value ? fmtMoney(s.value) : ""}</span></div>
    <div class="record-meta">
      <span class="badge badge-royal">Quer: ${esc(WANTS[s.want] || s.want || "—")}</span>
      ${s.installment ? `<span class="badge badge-gold">Parcela até ${fmtMoney(s.installment)}</span>` : ""}
      ${s.entryAvailable != null ? `<span class="badge badge-ok">Entrada disponível ${fmtMoney(s.entryAvailable)}</span>` : ""}
      ${s.urgency ? `<span class="badge ${s.urgency === "alta" ? "badge-bad" : s.urgency === "media" ? "badge-warn" : "badge-gray"}">Pressa: ${esc({ alta: "Alta", media: "Média", baixa: "Baixa" }[s.urgency] || s.urgency)}</span>` : ""}
      ${s.decisor ? `<span class="badge badge-gray">Decisor: ${esc(s.decisor)}</span>` : ""}
      ${s.deadline ? `<span class="badge badge-gray">Prazo: ${esc(s.deadline)}</span>` : ""}
      ${guarantor ? `<span class="badge ${s.hasGuarantor === "sim" ? "badge-ok" : "badge-warn"}">${s.hasGuarantor === "sim" ? "✓ " : "⚠ "}${esc(guarantor)}${s.guarantorWho ? ": " + esc(s.guarantorWho) : ""}</span>` : ""}
      ${s.bank ? `<span class="badge badge-gray">Banco: ${esc(s.bank)}</span>` : ""}
      ${s.restriction ? `<span class="badge badge-bad">⚠ Tem restrição${s.restrictionWhat ? ": " + esc(s.restrictionWhat) : ""}</span>` : `<span class="badge badge-ok">✓ Sem restrição</span>`}
      ${s.referralAsked ? `<span class="badge badge-gold">🤝 Indicação pedida${s.referralName ? ": " + esc(s.referralName) : ""}${s.referralPhone ? " · " + esc(s.referralPhone) : ""}</span>` : ""}
    </div>
    ${s.wantDetails ? `<p class="small muted" style="margin:11px 0 0">${esc(s.wantDetails)}</p>` : ""}
    ${s.referralNote ? `<p class="small muted" style="margin:6px 0 0">Indicação: ${esc(s.referralNote)}</p>` : ""}
    <div class="record-actions"><span class="spacer"></span>
      ${canWrite() ? `<button class="btn btn-ghost btn-sm" data-action="edit-survey" data-id="${esc(s.id)}">Editar</button>` : ""}
      ${isGestor() ? `<button class="btn btn-danger btn-sm" data-action="delete-survey" data-id="${esc(s.id)}">Excluir</button>` : ""}
    </div>
  </article>`;
}
function surveyFormModal(survey, presetLeadId) {
  const s = survey || {};
  const leadId = s.leadId || presetLeadId || "";
  /* Aberto pelo lead (ou editando atividade vinculada): sem opção de
     desvincular — o histórico fica dentro do lead. */
  const leadOpts = (leadId ? "" : `<option value="">Sem lead vinculado</option>`) + (D().leads || []).map((l) =>
    `<option value="${esc(l.id)}" ${l.id === (s.leadId || presetLeadId) ? "selected" : ""}>${esc(l.name)}</option>`).join("");
  const root = openModal(survey ? "Editar levantamento" : "Levantamento de necessidade",
    "Pergunte com calma e registre tudo: é isso que vira proposta certeira.",
    `<form id="survey-form" novalidate><div class="form-grid survey-form-grid">
      ${field("Lead vinculado", selectIn("sf-lead", leadOpts), { id: "sf-lead" })}
      ${field("Vendedor", selectIn("sf-seller", sellerOptions(s.sellerId || S.user.sellerId || "", "Selecione o vendedor", true)), { id: "sf-seller" })}
      <div class="form-section">1 · O que o cliente quer</div>
      ${field("O que ele quer?", selectIn("sf-want", optionsHtml(WANTS, s.want || "casa")), { id: "sf-want" })}
      ${field("Detalhes do desejo", textIn("sf-want-details", s.wantDetails, "Ex.: casa de 3 quartos no bairro X"), { id: "sf-want-details" })}
      ${field("Valor que atende (R$)", moneyIn("sf-value", s.value), { id: "sf-value", money: true })}
      ${field("Parcela que cabe no bolso (R$)", moneyIn("sf-installment", s.installment), { id: "sf-installment", money: true })}
      ${field("Entrada que tem disponível (R$)", moneyIn("sf-entry-available", s.entryAvailable), { id: "sf-entry-available", money: true })}
      <div class="form-section">2 · Pressa e decisão</div>
      ${field("Pressa / urgência", selectIn("sf-urgency", optionsHtml({ alta: "Alta — quer logo", media: "Média", baixa: "Baixa — pesquisando" }, s.urgency || "media")), { id: "sf-urgency" })}
      ${field("Prazo desejado", textIn("sf-deadline", s.deadline, "Ex.: até dezembro, 6 meses…"), { id: "sf-deadline" })}
      ${field("Quem decide a compra?", textIn("sf-decisor", s.decisor, "Ex.: ele e a esposa juntos"), { id: "sf-decisor" })}
      ${field("Estado civil", selectIn("sf-marital", optionsHtml(MARITAL, s.maritalStatus || "solteiro")), { id: "sf-marital" })}
      <div class="form-section">3 · Conhecimento e situação</div>
      ${field("Conhece consórcio?", selectIn("sf-knows-consorcio", optionsHtml(YES_NO, s.knowsConsorcio ? "sim" : "nao")), { id: "sf-knows-consorcio" })}
      ${field("Conhece financiamento?", selectIn("sf-knows-fin", optionsHtml(YES_NO, s.knowsFinanciamento ? "sim" : "nao")), { id: "sf-knows-fin" })}
      ${field("Conhece empréstimo?", selectIn("sf-knows-emp", optionsHtml(YES_NO, s.knowsEmprestimo ? "sim" : "nao")), { id: "sf-knows-emp" })}
      ${field("Banco que mais usa / movimenta", textIn("sf-bank", s.bank, "Ex.: Caixa, Nubank, Banco do Brasil…"), { id: "sf-bank" })}
      ${field("Tem alguma restrição?", selectIn("sf-restriction", optionsHtml(YES_NO, s.restriction ? "sim" : "nao")), { id: "sf-restriction" })}
      ${field("Qual restrição?", textIn("sf-restriction-what", s.restrictionWhat, "Ex.: nome no SPC, parcela atrasada…"), { id: "sf-restriction-what" })}
      <div class="form-section">4 · Fiador</div>
      ${field("Tem fiador?", selectIn("sf-has-guarantor", optionsHtml({ sim: "Sim, tem fiador", nao: "Não tem fiador", nao_sabe: "Não sabe" }, s.hasGuarantor || "nao_sabe")), { id: "sf-has-guarantor" })}
      ${field("Sabe o que é fiador?", selectIn("sf-knows-guarantor", optionsHtml(YES_NO, s.knowsGuarantor ? "sim" : "nao")), { id: "sf-knows-guarantor" })}
      ${field("Quem é o fiador?", textIn("sf-guarantor-who", s.guarantorWho, "Nome e relação (pai, irmão, sócio…)"), { id: "sf-guarantor-who", full: true })}
      <div class="form-section">5 · Pedir indicação</div>
      <p class="small muted" style="grid-column:1/-1;margin:0">Peça indicação ao cliente: quem ele indicar pode ajudar na liberação do lance embutido ou na antecipação da compra dele. Fale do bem que ele quer conquistar, sem prometer data de contemplação nem liberação garantida.</p>
      ${field("Pediu indicação?", selectIn("sf-referral-asked", optionsHtml(YES_NO, s.referralAsked ? "sim" : "nao")), { id: "sf-referral-asked" })}
      ${field("Nome do indicado", textIn("sf-referral-name", s.referralName, "Quem o cliente indicou"), { id: "sf-referral-name" })}
      ${field("Telefone / WhatsApp do indicado", textIn("sf-referral-phone", s.referralPhone, "Ex.: (94) 99999-9999"), { id: "sf-referral-phone" })}
      ${field("Observação da indicação", textIn("sf-referral-note", s.referralNote, "Ex.: vai passar o contato depois, indicado quer casa…"), { id: "sf-referral-note" })}
    </div>
    <div id="form-error" style="margin-top:16px"></div>
    <div class="modal-actions"><button type="button" class="btn btn-ghost" data-cancel>Cancelar</button>
    <button type="submit" class="btn btn-gold">${survey ? "Salvar alterações" : "Salvar levantamento"}</button></div></form>`, { wide: true });
  $("[data-cancel]", root).addEventListener("click", requestCloseModal);
  wireForm("survey-form", (form) => ({
    leadId: val(form, "sf-lead") || null, sellerId: val(form, "sf-seller") || null,
    want: val(form, "sf-want"), wantDetails: val(form, "sf-want-details"),
    value: moneyVal(form, "sf-value"), installment: moneyVal(form, "sf-installment"),
    entryAvailable: val(form, "sf-entry-available") ? moneyVal(form, "sf-entry-available") : null,
    urgency: val(form, "sf-urgency"), deadline: val(form, "sf-deadline"), decisor: val(form, "sf-decisor"),
    maritalStatus: val(form, "sf-marital"),
    knowsConsorcio: val(form, "sf-knows-consorcio") === "sim",
    knowsFinanciamento: val(form, "sf-knows-fin") === "sim",
    knowsEmprestimo: val(form, "sf-knows-emp") === "sim",
    restriction: val(form, "sf-restriction") === "sim", restrictionWhat: val(form, "sf-restriction-what"),
    bank: val(form, "sf-bank"), hasGuarantor: val(form, "sf-has-guarantor"),
    knowsGuarantor: val(form, "sf-knows-guarantor") === "sim", guarantorWho: val(form, "sf-guarantor-who"),
    referralAsked: val(form, "sf-referral-asked") === "sim",
    referralName: val(form, "sf-referral-name"), referralPhone: val(form, "sf-referral-phone"),
    referralNote: val(form, "sf-referral-note")
  }), (data) => survey ? put("/api/surveys/" + survey.id, data) : post("/api/surveys", data),
  survey ? "Levantamento atualizado." : "Levantamento salvo. Cliente entendido, proposta certeira!");
}

/* ============================================================
   VENDAS / FECHAMENTO GANHO
   ============================================================ */
function saleCardHtml(sale, opts) {
  opts = opts || {};
  const lead = leadById(sale.leadId);
  const adm = sale.administradoraId ? admById(sale.administradoraId) : null;
  const [statusLabel, statusCls] = SALE_STATUS[sale.status] || [sale.status, "badge-gray"];
  return `<article class="record ${sale.isTest ? "record-test" : ""}">
    <div class="record-head"><div class="who"><strong>${esc(sale.isTest ? (sale.clientName || "Cliente de teste") : (lead ? lead.name : "Cliente"))}</strong> ${sale.isTest ? `<span class="badge badge-test">🧪 VENDA DE TESTE</span>` : ""}
      <small>${fmtDate(sale.date)} · Vendedor: ${esc(sellerName(sale.sellerId))}${adm ? " · " + esc(adm.name) : ""}</small></div>
      <span class="money-big">${fmtMoney(sale.value)}</span></div>
    <div class="record-meta">
      <span class="badge ${statusCls}">${esc(statusLabel)}</span>
      <span class="badge badge-royal">${esc(SEGMENTS[sale.segment] || sale.segment || "")}</span>
      ${sale.isTest ? "" : referralBadgeHtml(referralOfSale(sale, lead))}
      ${sale.isTest ? `<span class="badge badge-test">Sem documentos · só para testar a Gamificação</span>` : `<span class="badge badge-dark">Grupo ${esc(sale.group || "—")} · Cota ${esc(sale.quota || "—")}${saleCodeLabel(sale.code) ? " · " + esc(saleCodeLabel(sale.code)) : ""}</span>`}
      <span class="badge badge-gray">1 cota</span>
      ${sale.isTest ? "" : sale.preCheckPending ? `<span class="badge badge-warn">⚠ Pré-checagem pendente</span>` : `<span class="badge badge-ok">Pré-checagem fixada</span>`}
      ${assemblyBadgeHtml(sale)}
      ${!sale.isTest && sale.leadId ? (missingRequiredDocs(sale.leadId).length
        ? `<span class="badge badge-bad">Documentos ${fmtNum(4 - missingRequiredDocs(sale.leadId).length)}/4</span>`
        : `<span class="badge badge-ok">✓ Documentos 4/4</span>`) : ""}
    </div>
    <dl class="kv">
      ${sale.isTest ? "" : `<div><dt>Código (COD)</dt><dd>${saleCodeLabel(sale.code) ? `<strong class="sale-code">${esc(saleCodeLabel(sale.code))}</strong>` : "—"}</dd></div>
      <div><dt>Carta total / contratada</dt><dd>${fmtMoney(sale.value)}</dd></div>
      <div><dt>Carta líquida (cliente pega)</dt><dd><strong class="sale-net">${saleNetCredit(sale) == null ? "—" : fmtMoney(saleNetCredit(sale))}</strong></dd></div>`}
      <div><dt>Lance embutido</dt><dd>${sale.bidPercent ? fmtPct(sale.bidPercent) + " · " + fmtMoney(sale.bidValue) : "—"}</dd></div>
      <div><dt>Entrada</dt><dd>${sale.entryValue == null ? "—" : fmtMoney(sale.entryValue)}</dd></div>
      <div><dt>Parcela original</dt><dd>${fmtMoney(sale.installmentOriginal)}</dd></div>
      <div><dt>Parcela reduzida</dt><dd>${fmtMoney(sale.installmentReduced)}</dd></div>
    </dl>
    ${sale.status === "devolvida" && sale.review && sale.review.reason
      ? `<div class="missing-box" style="margin-top:13px"><strong>Devolvida pelo administrativo:</strong>${esc(sale.review.reason)}<br><span class="small">Corrija e reenvie para nova conferência.</span></div>` : ""}
    ${sale.isTest
      ? `<p class="small" style="margin:11px 0 0"><strong>🧪 Venda de teste</strong> registrada pelo gestor só para testar a Gamificação e a comemoração. Não é venda real: exclua depois do teste.</p>`
      : sale.status === "aprovada" && sale.review
        ? `<p class="small muted" style="margin:11px 0 0">Aprovada em ${fmtDateTime(sale.review.at)} — já conta no Painel, na Gamificação e nos Gráficos e já lançou automática no borderô da semana${assemblyConfirmedSale(sale) ? ", pronta para enviar (assembleia confirmada)" : " como prevista, aguardando a assembleia"}.</p>` : ""}
    ${opts.actions === false ? "" : sale.isTest
      ? (isGestor() ? `<div class="record-actions"><span class="spacer"></span>
          <button class="btn btn-danger btn-sm" data-action="delete-test-sale" data-id="${esc(sale.id)}">Excluir venda de teste</button>
        </div>` : "")
      : !canWrite() ? (sale.leadId ? `<div class="record-actions"><span class="spacer"></span>
      <button class="btn btn-royal btn-sm" data-action="docs-sale" data-id="${esc(sale.id)}">Documentos</button>
      <button class="btn btn-royal btn-sm" data-action="ficha-sale" data-id="${esc(sale.id)}">Ficha cadastral</button>
    </div>` : "") : `<div class="record-actions"><span class="spacer"></span>
      ${sale.leadId ? `<button class="btn btn-royal btn-sm" data-action="docs-sale" data-id="${esc(sale.id)}">Documentos</button>
      <button class="btn btn-royal btn-sm" data-action="ficha-sale" data-id="${esc(sale.id)}">Ficha cadastral</button>` : ""}
      ${sale.status === "devolvida" ? `<button class="btn btn-gold btn-sm" data-action="resubmit-sale" data-id="${esc(sale.id)}">Corrigir e reenviar</button>` : ""}
      <button class="btn btn-ghost btn-sm" data-action="edit-sale" data-id="${esc(sale.id)}">Editar venda</button>
    </div>`}
  </article>`;
}
function viewVendas() {
  const allSales = (D().sales || []).slice().sort((a, b) => String(b.createdAt || "").localeCompare(String(a.createdAt || "")));
  const sales = S.saleSource
    ? allSales.filter((s) => !s.isTest && referralOfSale(s, leadById(s.leadId)).source === S.saleSource)
    : allSales;
  const referralApproved = allSales.filter((s) => !s.isTest && s.status === "aprovada"
    && String(s.date || "").startsWith(S.month)
    && referralOfSale(s, leadById(s.leadId)).source === "indicacao");
  const counts = { aguardando: 0, aprovada: 0, devolvida: 0 };
  sales.forEach((s) => { if (counts[s.status] != null) counts[s.status]++; });
  return `
  <h2 class="section-title" style="margin-top:2px">Vendas registradas <span class="badge badge-royal">${fmtNum(sales.length)}</span></h2>
  <div class="toolbar">
    <select class="select-pill" id="sale-source" aria-label="Filtrar vendas por captação">${optionsHtml(SOURCES, S.saleSource, "Todas as captações")}</select>
    <span class="badge badge-gold">🤝 ${plural(referralApproved.length, "fechamento por indicação aprovado", "fechamentos por indicação aprovados")} em ${esc(monthLabel(S.month))}</span>
    <span class="badge badge-warn">${fmtNum(counts.aguardando)} aguardando conferência</span>
    <span class="badge badge-ok">${plural(counts.aprovada, "aprovada", "aprovadas")}</span>
    <span class="badge badge-bad">${plural(counts.devolvida, "devolvida", "devolvidas")}</span>
    ${sales.some((s) => s.isTest) ? `<span class="badge badge-test">🧪 ${plural(sales.filter((s) => s.isTest).length, "venda de teste", "vendas de teste")}</span>` : ""}
    <span class="spacer"></span>
    ${isGestor() ? `<button class="btn btn-test" data-action="new-test-sale">🧪 Registrar venda de teste</button>` : ""}
    ${canWrite() ? `<button class="btn btn-gold" data-action="new-sale">Fechamento ganho</button>` : ""}
  </div>
  ${sales.some((s) => s.isTest) ? `<div class="test-sale-warning" role="alert">⚠ Há venda de teste nesta lista, contando na Gamificação só para o teste. Exclua a venda de teste quando terminar — ela não é resultado real.</div>` : ""}
  <p class="muted small" style="margin:0 0 16px">Toda venda nasce <strong>aguardando conferência do administrativo</strong> e só entra na Gamificação, no ranking e nas metas depois de aprovada. Para aprovar, são obrigatórios: <strong>documentação conferida, pagamento conferido e comprovante de pagamento conferido</strong>. A pré-checagem pode chegar depois (2 a 4 dias após o contrato): a venda pode ser aprovada sem o áudio, mas o alerta continua até ele ser fixado.</p>
  ${sales.length ? `<div class="grid grid-2">${pagedSlice("vendas", S.month + "|" + S.saleSource, sales).map((s) => saleCardHtml(s)).join("")}</div>${showMoreHtml("vendas", sales.length)}`
    : emptyState("Nenhuma venda registrada ainda", canWrite() ? "Feche a primeira venda: ela vai para a conferência do administrativo e, aprovada, entra no pódio." : "Ainda não há vendas registradas. Quando um vendedor fechar, a venda aparece aqui e na fila de conferência do administrativo.", "vendas",
        canWrite() ? ctaAction("new-sale", "Fechamento ganho") : "")}`;
}

/* Exceção de teste do gestor: venda fictícia aprovada na hora, sem
   documentos, só para testar Gamificação e comemoração. */
function testSaleModal() {
  if (!isGestor()) { toast("Só o gestor pode registrar venda de teste.", true); return; }
  if (!(D().sellers || []).length) {
    toast("Cadastre um vendedor na aba Equipe antes de registrar a venda de teste.", true);
    return;
  }
  const root = openModal("🧪 Registrar venda de teste",
    "Exceção só para o gestor testar a Gamificação e a comemoração. Sem documentos, sem CPF, sem grupo/cota e sem conferência do administrativo: nasce aprovada e entra no pódio na hora.",
    `<form id="test-sale-form" novalidate>
    <div class="test-sale-warning" role="alert">⚠ Isto <strong>não é uma venda real</strong>. Ela fica marcada como <strong>TESTE</strong> em todo o CRM e deve ser <strong>excluída depois do teste</strong>, na aba Vendas. A trava das vendas reais continua igual.</div>
    <div class="form-grid">
      ${field("Vendedor", selectIn("ts-seller", sellerOptions(S.user.sellerId || "", "Selecione o vendedor", true)), { id: "ts-seller", required: true })}
      ${field("Valor da venda de teste (R$)", moneyIn("ts-value", 300000), { id: "ts-value", money: true, required: true, help: "Digite só os números: vira 300.000,00 automaticamente." })}
      ${field("Segmento", selectIn("ts-segment", optionsHtml(SEGMENTS, "veiculos")), { id: "ts-segment" })}
      ${field("Cliente fictício", textIn("ts-client", "Cliente de teste", "Cliente de teste"), { id: "ts-client" })}
    </div>
    <div id="form-error" style="margin-top:16px"></div>
    <div class="modal-actions">
      <button type="button" class="btn btn-ghost" data-cancel>Cancelar</button>
      <button type="submit" class="btn btn-test">🧪 Registrar e comemorar</button>
    </div>
  </form>`);
  $("[data-cancel]", root).addEventListener("click", requestCloseModal);
  const form = $("#test-sale-form", root);
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const btn = $("[type=submit]", form);
    const errBox = $("#form-error", form);
    const data = {
      sellerId: val(form, "ts-seller"),
      value: moneyVal(form, "ts-value"),
      segment: val(form, "ts-segment"),
      clientName: val(form, "ts-client") || "Cliente de teste"
    };
    if (!data.sellerId) { errBox.innerHTML = formErrorHtml(new Error("Selecione o vendedor da venda de teste.")); return; }
    if (!data.value || data.value <= 0) { errBox.innerHTML = formErrorHtml(new Error("Informe o valor da venda de teste (maior que zero).")); return; }
    const btnLabel = btn.innerHTML;
    btn.disabled = true; btn.setAttribute("aria-busy", "true"); btn.textContent = "Registrando…";
    errBox.innerHTML = "";
    unlockCelebrationSound(); /* dentro do clique: destrava o som da comemoração */
    const before = D();
    try {
      const sale = await post("/api/sales/test", data);
      closeModal();
      S.tab = "gamificacao";
      await refresh(true);
      const cel = sale.celebration || saleCelebrationKind(before, D(), sale.sellerId);
      const seller = sellerById(sale.sellerId);
      enqueueCelebration({
        eventId: sale.celebration ? sale.celebration.id : null,
        kind: cel.kind, detail: cel.detail, isTest: true,
        raceSound: (sale.celebration && sale.celebration.raceSound) || cel.raceSound,
        sellerName: sellerName(sale.sellerId), value: sale.value,
        sellerId: sale.sellerId,
        sellerPhoto: (sale.celebration && sale.celebration.sellerPhoto)
          || (seller && seller.photo) || null,
        teamName: (sale.celebration && sale.celebration.teamName)
          || (seller && seller.teamId && teamById(seller.teamId) ? teamById(seller.teamId).name : "")
      });
    } catch (e) {
      errBox.innerHTML = formErrorHtml(e);
      btn.disabled = false; btn.removeAttribute("aria-busy"); btn.innerHTML = btnLabel;
    }
  });
}
function saleFormModal(sale, presetLeadId) {
  const s = sale || {};
  const leadId = s.leadId || presetLeadId || "";
  const lead = leadId ? leadById(leadId) : null;
  const leadOpts = `<option value="">Selecione o cliente (lead)</option>` + (D().leads || []).map((l) =>
    `<option value="${esc(l.id)}" ${l.id === leadId ? "selected" : ""}>${esc(l.name)}${l.credit ? " · crédito " + fmtMoney(l.credit) : ""}</option>`).join("");
  const bid = Number(s.bidPercent) || 30;
  const bidChoice = [25, 30, 40, 50].includes(bid) ? String(bid) : "outro";
  const initialNet = sale ? saleNetCredit(s) : autoNetCredit(lead && lead.credit, bid);
  const root = openModal(sale ? "Editar venda" : "Fechamento ganho",
    "Venda vinculada ao cliente, sem venda avulsa. Ao salvar, ela vai para a conferência do administrativo.",
    `<form id="sale-form" novalidate>
    ${sale && sale.status === "aprovada" ? `<div class="form-note" role="alert">Ao salvar, a venda volta para conferência do administrativo.</div>` : ""}
    <div class="form-grid">
      ${field("Cliente (lead)", selectIn("vf-lead", leadOpts), { id: "vf-lead", required: true })}
      <div class="field full" id="vf-lead-lock" hidden><p class="form-note" role="status" style="margin:0">Aguarde o envio do documento ou da gravação terminar para trocar o cliente. Assim nenhum arquivo vai para o cadastro errado.</p></div>
      ${field("Vendedor", selectIn("vf-seller", sellerOptions(s.sellerId || (lead && lead.sellerId) || S.user.sellerId || "", "Selecione o vendedor", true)), { id: "vf-seller", required: true })}
      ${field("Carta total / contratada (R$)", moneyIn("vf-value", s.value || (lead && lead.credit)), { id: "vf-value", money: true, required: true, help: "É a carta que está sendo vendida. A carta líquida do cliente sai dela menos o lance embutido." })}
      ${field("Segmento", selectIn("vf-segment", optionsHtml(SEGMENTS, s.segment || (lead && lead.segment) || "veiculos")), { id: "vf-segment" })}
      ${field("Captação", selectIn("vf-source", optionsHtml(SOURCES, referralOfSale(s, lead).source)), { id: "vf-source", help: "Vem do cadastro do cliente. Fechou por indicação? Confira quem indicou abaixo." })}
      <div id="vf-referral-fields" style="display:none;grid-column:1/-1"><div class="form-grid">
        ${field("Indicado por (cliente cadastrado)", selectIn("vf-referred-lead", referrerOptions(referralOfSale(s, lead).referredByLeadId || "", leadId)), { id: "vf-referred-lead" })}
        ${field("Indicado por (nome)", textIn("vf-referred-name", referralOfSale(s, lead).referredByName, "Nome de quem indicou"), { id: "vf-referred-name" })}
      </div></div>
      ${field("Data da venda", dateIn("vf-date", s.date || todaySP()), { id: "vf-date", required: true })}
      ${field("Administradora", selectIn("vf-adm", admOptions(s.administradoraId || (lead && lead.administradoraId))), { id: "vf-adm", required: true })}
      ${field("Grupo", textIn("vf-group", s.group || (lead && lead.group), "Ex.: 1234"), { id: "vf-group", required: true })}
      ${field("Cota", textIn("vf-quota", s.quota || (lead && lead.quota), "Ex.: 056"), { id: "vf-quota", required: true })}
      ${field("Código (COD)", selectIn("vf-code", saleCodeOptions(s.code)), { id: "vf-code", help: "Código 1 a 7 da tabela (cada código é uma comissão). Aparece em destaque na ficha cadastral para o administrativo preencher na administradora sem errar." })}
      <div class="form-section">Lance embutido — quanto o cliente pega</div>
      <div class="field full"><label>Lance embutido</label>
        <div class="radio-cards" role="radiogroup" aria-label="Percentual de lance embutido">
          ${[25, 30, 40, 50].map((p) => `<label class="radio-card"><input type="radio" name="vf-bid" value="${p}" ${bidChoice === String(p) ? "checked" : ""}><span><strong>${p}%</strong><small class="radio-net" id="vf-net-${p}">cliente pega —</small></span></label>`).join("")}
          <label class="radio-card"><input type="radio" name="vf-bid" value="outro" ${bidChoice === "outro" ? "checked" : ""}><span><strong>Outro %</strong><small class="radio-net">digite ao lado</small></span></label>
        </div></div>
      ${field("Outro percentual (%)", `<input id="vf-bid-custom" type="number" min="0" step="0.1" value="${bidChoice === "outro" ? esc(bid) : ""}" placeholder="Ex.: 35">`, { id: "vf-bid-custom" })}
      <div class="field"><label>Valor do lance embutido</label>
        <div class="bid-estimate"><span class="muted small">sobre a carta total</span><strong id="vf-bid-estimate">R$ 0,00</strong>
        <span class="bid-net-line">Cliente pega líquido: <strong id="vf-net-estimate">—</strong></span></div></div>
      <div class="form-section">Valores do fechamento</div>
      ${field("Carta líquida que o cliente pega (R$)", moneyIn("vf-net", initialNet), { id: "vf-net", money: true, className: "field-net", help: "Calculada na hora: carta total menos o lance embutido. Se a administradora informar outro líquido, edite aqui; apagar o campo volta para o cálculo automático." })}
      ${field("Valor de entrada (R$)", moneyIn("vf-entry", s.entryValue), { id: "vf-entry", money: true, help: "Pode ficar em branco se não houver entrada." })}
      ${field("Parcela original (R$)", moneyIn("vf-inst-orig", s.installmentOriginal), { id: "vf-inst-orig", money: true, required: true })}
      ${field("Parcela reduzida (R$)", moneyIn("vf-inst-red", s.installmentReduced), { id: "vf-inst-red", money: true, required: true })}
      ${field("Renda mensal do cliente (R$)", moneyIn("vf-income", lead && lead.monthlyIncome), { id: "vf-income", money: true, required: true, help: "Obrigatória no fechamento e fica gravada no cadastro do cliente." })}
      <div class="field full">${incomeRuleBoxHtml("vf-income-rule")}</div>
      <div class="form-section">Documentação obrigatória e pré-checagem</div>
      <div class="field full">
        <p class="form-note" style="margin:0 0 12px"><strong>Trava de finalização:</strong> a venda só finaliza com a <strong>ficha completa</strong> do cliente (RG, CPF, nascimento, estado civil, profissão, endereço completo, segmento e captação), a <strong>renda mensal de pelo menos 4x a parcela</strong> e os <strong>4 documentos obrigatórios fixados</strong> no cliente (documento pessoal, comprovante de residência, comprovante de renda e contrato/proposta). O <strong>comprovante de pagamento</strong> é obrigatório para o administrativo aprovar. O <strong>áudio da pré-checagem</strong> pode chegar depois (2 a 4 dias após o contrato): não trava, mas o alerta âmbar continua até fixar. Salvar o cadastro do cliente sem finalizar continua liberado.</p>
        <div id="vf-docs">${docsPanelHtml(leadId)}</div>
      </div>
    </div>
    <div id="form-error" style="margin-top:16px"></div>
    <div class="modal-actions"><button type="button" class="btn btn-ghost" data-cancel>Cancelar</button>
    <button type="submit" class="btn btn-gold">${!sale ? "Salvar e enviar ao administrativo"
      : sale.status === "devolvida" ? "Salvar e reenviar ao administrativo"
      : sale.status === "aprovada" ? "Salvar e enviar para nova conferência"
      : "Salvar alterações"}</button></div></form>`, { wide: true });
  const form = $("#sale-form", root);
  const saleSourceSel = $("#vf-source", form);
  const toggleSaleReferral = () => {
    $("#vf-referral-fields", form).style.display = saleSourceSel.value === "indicacao" ? "" : "none";
  };
  saleSourceSel.addEventListener("change", toggleSaleReferral); toggleSaleReferral();
  $("#vf-referred-lead", form).addEventListener("change", (e) => {
    const who = leadById(e.target.value);
    if (who) $("#vf-referred-name", form).value = who.name;
  });
  const bidPercent = () => {
    const chosen = $("input[name=vf-bid]:checked", form);
    if (!chosen) return 0;
    return chosen.value === "outro" ? (parseFloat($("#vf-bid-custom", form).value.replace(",", ".")) || 0) : Number(chosen.value);
  };
  let netManual = !!s.netCreditManual;
  const updateEstimate = () => {
    const value = parseMoney($("#vf-value", form).value);
    const pctBid = bidPercent();
    $("#vf-bid-estimate", form).textContent = fmtMoney(Math.round(value * pctBid) / 100);
    for (const p of [25, 30, 40, 50]) {
      const el = $("#vf-net-" + p, form);
      if (el) el.textContent = value > 0 ? "cliente pega " + fmtMoney(autoNetCredit(value, p)) : "cliente pega —";
    }
    const auto = autoNetCredit(value, pctBid);
    $("#vf-net-estimate", form).textContent = auto == null ? "—" : fmtMoney(auto);
    if (!netManual) $("#vf-net", form).value = moneyInputValue(auto);
  };
  $("#vf-net", form).addEventListener("input", () => {
    const value = parseMoney($("#vf-value", form).value);
    const typed = $("#vf-net", form).value ? parseMoney($("#vf-net", form).value) : null;
    netManual = typed !== null && typed !== autoNetCredit(value, bidPercent());
  });
  const updateIncomeRule = () => {
    const typed = $("#vf-income", form).value.trim();
    paintIncomeRule($("#vf-income-rule", form), incomeRuleCalc(
      typed ? parseMoney(typed) : null,
      parseMoney($("#vf-inst-orig", form).value),
      parseMoney($("#vf-inst-red", form).value)),
      sale && sale.incomeRuleException);
  };
  form.addEventListener("input", updateEstimate);
  form.addEventListener("change", updateEstimate);
  form.addEventListener("input", updateIncomeRule);
  form.addEventListener("change", updateIncomeRule);
  updateIncomeRule();
  /* Troca de cliente: com upload/gravação/pedido de microfone em
     andamento o select está travado (syncSaleLeadLock); se mesmo
     assim houver tentativa, volta para o cliente anterior e avisa.
     Troca liberada cancela o gravador sempre — inclusive para "sem
     cliente" — e só então troca o painel de documentos. */
  let currentLeadId = leadId || "";
  const wireSaleDocs = () => {
    const holder = $("#vf-docs", form);
    if (holder) wireDocsPanel(holder, currentLeadId);
  };
  $("#vf-lead", form).addEventListener("change", (e) => {
    const nextLeadId = e.target.value || "";
    if (nextLeadId === currentLeadId) return;
    if (docOpsBusy()) {
      e.target.value = currentLeadId;
      syncSaleLeadLock();
      toast("Aguarde o envio do documento ou da gravação terminar para trocar o cliente. Assim nenhum arquivo vai para o cadastro errado.", true);
      return;
    }
    cancelActiveDocRecorder();
    currentLeadId = nextLeadId;
    /* Ao trocar o cliente, puxa vendedor/segmento/crédito dele. */
    const l = leadById(nextLeadId);
    if (l) {
      if (l.sellerId) $("#vf-seller", form).value = l.sellerId;
      if (l.segment) $("#vf-segment", form).value = l.segment;
      if (l.administradoraId) $("#vf-adm", form).value = l.administradoraId;
      if (l.credit && !parseMoney($("#vf-value", form).value)) $("#vf-value", form).value = moneyInputValue(l.credit);
      const ref = referralOfLead(l);
      saleSourceSel.value = ref.source;
      $("#vf-referred-name", form).value = ref.referredByName;
      $("#vf-referred-lead", form).innerHTML = referrerOptions(ref.referredByLeadId || "", l.id);
      toggleSaleReferral();
      if (l.group && !$("#vf-group", form).value) $("#vf-group", form).value = l.group;
      if (l.quota && !$("#vf-quota", form).value) $("#vf-quota", form).value = l.quota;
      /* Renda é do cliente: trocar o cliente troca a renda exibida. */
      $("#vf-income", form).value = moneyInputValue(l.monthlyIncome);
      updateEstimate();
      updateIncomeRule();
    } else {
      $("#vf-income", form).value = "";
      updateIncomeRule();
    }
    const holder = $("#vf-docs", form);
    if (holder) { holder.innerHTML = docsPanelHtml(nextLeadId); wireSaleDocs(); }
  });
  wireSaleDocs();
  syncSaleLeadLock(); /* envio de outra tela ainda em andamento trava aqui também */
  $("[data-cancel]", root).addEventListener("click", requestCloseModal);
  wireForm("sale-form", (f) => {
    const pctBid = bidPercent();
    const value = moneyVal(f, "vf-value");
    return {
      leadId: val(f, "vf-lead") || null, sellerId: val(f, "vf-seller") || null,
      source: val(f, "vf-source"),
      referredByLeadId: val(f, "vf-source") === "indicacao" ? (val(f, "vf-referred-lead") || null) : null,
      referredByName: val(f, "vf-source") === "indicacao" ? val(f, "vf-referred-name") : "",
      value, segment: val(f, "vf-segment"), date: val(f, "vf-date"),
      group: val(f, "vf-group"), quota: val(f, "vf-quota"),
      administradoraId: val(f, "vf-adm") || null,
      code: val(f, "vf-code") ? Number(val(f, "vf-code")) : null,
      bidPercent: pctBid, bidValue: Math.round(value * pctBid) / 100,
      netCredit: val(f, "vf-net") ? moneyVal(f, "vf-net") : null,
      entryValue: val(f, "vf-entry") ? moneyVal(f, "vf-entry") : null,
      installmentOriginal: moneyVal(f, "vf-inst-orig"), installmentReduced: moneyVal(f, "vf-inst-red"),
      monthlyIncome: val(f, "vf-income") ? moneyVal(f, "vf-income") : null
    };
  }, async (data) => {
    if (sale) {
      await put("/api/sales/" + sale.id, data);
      if (sale.status === "devolvida") await post("/api/sales/" + sale.id + "/resubmit", {});
    } else await post("/api/sales", data);
  }, sale ? (sale.status === "devolvida" ? "Venda corrigida e reenviada ao administrativo."
            : sale.status === "aprovada" ? "Venda atualizada. Ela voltou para conferência do administrativo."
            : "Venda atualizada.")
          : "Fechamento registrado! A venda aguarda conferência do administrativo para entrar na Gamificação.");
}

/* ============================================================
   ADMINISTRATIVO — fila de conferência
   ============================================================ */
/* Relatório do ponto — fim de ciclo: cai aqui sozinho, vindo do
   ponto eletrônico. Só gestor/administrativo recebem no estado
   (vendedor recebe lista vazia e nem a seção aparece p/ ele). */
const PONTO_REPORT_STATUS = {
  pendente: ["Pendente de conferência", "badge-warn"],
  aprovado: ["Aprovado", "badge-royal"],
  enviado: ["Enviado ao contador", "badge-ok"]
};
const fmtMinutes = (min) => {
  const n = Math.max(0, Math.round(Number(min) || 0));
  if (n < 60) return fmtNum(n) + " min";
  return fmtNum(Math.floor(n / 60)) + "h" + String(n % 60).padStart(2, "0");
};
function pontoReportCardHtml(report) {
  const sum = report.summary || {};
  const [statusLabel, statusClass] = PONTO_REPORT_STATUS[report.status]
    || PONTO_REPORT_STATUS.pendente;
  const details = Array.isArray(sum.inconsistencyDetails) ? sum.inconsistencyDetails : [];
  const employees = Array.isArray(report.employees) ? report.employees : [];
  const approvedLine = report.approvedByName
    ? "Aprovado por " + esc(report.approvedByName) + " em " + esc(fmtDateTime(report.approvedAt)) : "";
  const sentLine = report.sentByName
    ? "Enviado por " + esc(report.sentByName) + " em " + esc(fmtDateTime(report.sentAt)) : "";
  return `<div class="card ponto-report">
    <div class="ponto-report-head">
      <strong>${esc(monthLabel(report.cycle))}</strong>
      <span class="badge ${statusClass}">${esc(statusLabel)}</span>
      <span class="muted small">Recebido em ${esc(fmtDateTime(report.receivedAt))}</span>
    </div>
    <dl class="kv">
      <div><dt>Funcionários</dt><dd>${fmtNum(sum.employees)}</dd></div>
      <div><dt>Horas trabalhadas</dt><dd>${esc(sum.worked || fmtMinutes(sum.workedMinutes))}</dd></div>
      <div><dt>Faltas</dt><dd>${fmtNum(sum.absences)}</dd></div>
      <div><dt>Atrasos</dt><dd>${esc(fmtMinutes(sum.lateMinutes))}</dd></div>
      <div><dt>Horas extras</dt><dd>${esc(sum.overtime || fmtMinutes(sum.overtimeMinutes))}</dd></div>
      <div><dt>Inconsistências</dt><dd>${fmtNum(sum.inconsistencies)}</dd></div>
    </dl>
    ${details.length ? `<p class="ponto-report-sub"><strong>Inconsistências a conferir</strong></p>
    <ul class="ponto-inconsistencies">${details.slice(0, 10).map((item) =>
      `<li>${esc(item.employeeName || "Funcionário")} · ${esc(fmtDate(item.date))} · ${esc(item.label || item.type || "Inconsistência")}</li>`).join("")}</ul>
    ${details.length > 10 ? `<p class="muted small">+${fmtNum(details.length - 10)} inconsistência(s) no arquivo do contador.</p>` : ""}` : ""}
    ${employees.length ? `<div class="ponto-table-wrap"><table class="ponto-table">
      <thead><tr><th>Funcionário</th><th>Horas</th><th>Faltas</th><th>Atrasos</th><th>Extras</th><th>Inconsist.</th></tr></thead>
      <tbody>${employees.map((e) => `<tr>
        <td>${esc(e.name || "—")}</td>
        <td>${esc(e.worked || fmtMinutes(e.workedMinutes))}</td>
        <td>${fmtNum(e.absences)}</td>
        <td>${esc(fmtMinutes(e.lateMinutes))}</td>
        <td>${esc(e.overtime || fmtMinutes(e.overtimeMinutes))}</td>
        <td>${fmtNum(e.inconsistencies)}</td></tr>`).join("")}</tbody></table></div>` : ""}
    ${approvedLine || sentLine ? `<p class="muted small ponto-report-meta">${[approvedLine, sentLine].filter(Boolean).join(" · ")}</p>` : ""}
    <div class="record-actions">
      <a class="btn btn-royal btn-sm" href="/api/ponto-reports/${esc(report.id)}/file.csv" download>Baixar arquivo do contador</a>
      ${report.status === "pendente"
        ? `<button class="btn btn-gold btn-sm" data-action="ponto-report-approve" data-id="${esc(report.id)}">Aprovar conferência</button>` : ""}
      ${report.status === "aprovado"
        ? `<button class="btn btn-gold btn-sm" data-action="ponto-report-sent" data-id="${esc(report.id)}">Registrar envio ao contador</button>` : ""}
    </div>
  </div>`;
}
function pontoReportsHtml() {
  if (!canReview()) return "";
  const reports = D().pontoReports || [];
  const title = `<h2 class="section-title" style="margin-top:0">Relatório do ponto — fim de ciclo${reports.length ? ` <span class="badge badge-warn">${fmtNum(reports.length)}</span>` : ""}</h2>`;
  if (!reports.length) {
    return `${title}<p class="muted small" style="margin:-4px 0 18px 18px">Nenhum relatório ainda. No fim do ciclo, o relatório do ponto eletrônico cai aqui automaticamente para conferir, baixar o arquivo do contador e registrar o envio.</p>`;
  }
  const pending = reports.filter((r) => r.status === "pendente").length;
  return `${title}
  ${pending ? `<div class="alert-amber" role="alert"><div><strong>Relatório do ponto aguardando conferência</strong>
    <p>${plural(pending, "relatório pendente", "relatórios pendentes")} de conferência. Confira as inconsistências, aprove e registre o envio ao contador.</p></div></div>` : ""}
  ${reports.slice(0, 12).map(pontoReportCardHtml).join("")}
  ${reports.length > 12 ? `<p class="muted small">+${fmtNum(reports.length - 12)} relatório(s) de ciclos anteriores guardados.</p>` : ""}`;
}
function viewAdministrativo() {
  const d = D();
  const queue = (d.reviewQueue || []).map(saleById).filter(Boolean);
  const byRecent = (a, b) => String(b.updatedAt || b.createdAt || "").localeCompare(String(a.updatedAt || a.createdAt || ""));
  const returned = (d.sales || []).filter((s) => s.status === "devolvida").sort(byRecent);
  const approved = (d.sales || []).filter((s) => s.status === "aprovada").sort(byRecent);
  /* Aprovadas do mês selecionado (data da decisão, senão atualização/venda). */
  const approvedThisMonth = approved.filter((s) =>
    String((s.review && s.review.at) || s.updatedAt || s.date || "").slice(0, 7) === S.month);
  const decided = (d.sales || []).filter((s) => s.status !== "aguardando").sort(byRecent).slice(0, 8);
  const awaitingAssembly = approved.filter((s) => !s.isTest && !assemblyConfirmedSale(s));
  return `
  ${pontoReportsHtml()}
  <section class="admin-hero">${icon("administrativo")}
    <div><h3>Conferência do administrativo</h3>
    <p>Antes de a venda entrar na Gamificação, no ranking e nas metas, o administrativo confere três itens <strong>obrigatórios para aprovar</strong>: <strong>documentação</strong>, <strong>pagamento feito</strong> e <strong>comprovante de pagamento</strong>. A <strong>pré-checagem</strong> pode chegar depois (2 a 4 dias após o contrato): dá para aprovar sem o áudio, e o alerta continua até ele ser fixado. Devolvida, a venda volta ao vendedor com o motivo para corrigir e reenviar. A <strong>ficha cadastral</strong> é da SS Capital Prime: abra aqui e use os dados como guia enquanto preenche no sistema da administradora.</p></div>
  </section>
  <div class="admin-stats">
    <div class="admin-stat warn"><span class="admin-stat-num">${fmtNum(queue.length)}</span><span class="admin-stat-label">Aguardando conferência</span></div>
    <div class="admin-stat bad"><span class="admin-stat-num">${fmtNum(returned.length)}</span><span class="admin-stat-label">Devolvidas aguardando correção</span></div>
    <div class="admin-stat ok"><span class="admin-stat-num">${fmtNum(approvedThisMonth.length)}</span><span class="admin-stat-label">Aprovadas em ${esc(monthLabel(S.month))}</span></div>
    <div class="admin-stat warn"><span class="admin-stat-num">${fmtNum(awaitingAssembly.length)}</span><span class="admin-stat-label">Aguardando assembleia</span></div>
  </div>
  <h2 class="section-title">Fila aguardando conferência <span class="badge badge-warn">${fmtNum(queue.length)}</span></h2>
  ${queue.length ? `<div class="grid grid-2">${pagedSlice("admin-fila", "", queue).map((sale) => `
      <div>${saleCardHtml(sale, { actions: false })}
      <div class="record-actions" style="margin-top:10px">
        ${sale.leadId ? `<button class="btn btn-royal" data-action="docs-sale" data-id="${esc(sale.id)}">Documentos</button>
        <button class="btn btn-royal" data-action="ficha-sale" data-id="${esc(sale.id)}">Ficha cadastral</button>` : ""}
        ${canReview()
          ? `<button class="btn btn-gold" data-action="review-sale" data-id="${esc(sale.id)}">Conferir e decidir</button>`
          : `<span class="badge badge-gray">Aguardando o administrativo conferir</span>`}
      </div></div>`).join("")}</div>${showMoreHtml("admin-fila", queue.length)}`
    : `<div class="card empty-card">${emptyState("Fila em dia",
        "Nenhuma venda aguardando conferência agora. Quando um vendedor fechar uma venda, ela aparece aqui: para aprovar, confira a documentação, o pagamento e o comprovante (obrigatórios); a pré-checagem pode chegar depois, com o alerta ativo até o áudio ser fixado.",
        "check", ctaTab("gamificacao", "Ver a Gamificação"))}</div>`}
  ${returned.length ? `<h2 class="section-title">Devolvidas aguardando correção <span class="badge badge-bad">${fmtNum(returned.length)}</span></h2>
    <p class="muted small" style="margin:-4px 0 12px 18px">Voltaram ao vendedor com o motivo. Corrigidas e reenviadas, elas retornam para a fila de conferência.</p>
    <div class="grid grid-2">${pagedSlice("admin-devolvidas", "", returned).map((s) => saleCardHtml(s)).join("")}</div>${showMoreHtml("admin-devolvidas", returned.length)}` : ""}
  ${awaitingAssembly.length ? `<h2 class="section-title">Aguardando assembleia <span class="badge badge-warn">${fmtNum(awaitingAssembly.length)}</span></h2>
    <p class="muted small" style="margin:-4px 0 12px 18px">Já lançaram automáticas no borderô da semana como previstas. Quando o cliente for checado e a assembleia passar, confirme a data aqui: aí o borderô fica pronto para enviar.</p>
    <div class="grid grid-2">${pagedSlice("admin-assembleia", "", awaitingAssembly).map((sale) => `
      <div>${saleCardHtml(sale, { actions: false })}
      <div class="record-actions" style="margin-top:10px">
        ${canReview()
          ? `<button class="btn btn-gold" data-action="assembly-sale" data-id="${esc(sale.id)}">Confirmar assembleia</button>`
          : `<span class="badge badge-gray">Aguardando o administrativo confirmar</span>`}
      </div></div>`).join("")}</div>${showMoreHtml("admin-assembleia", awaitingAssembly.length)}` : ""}
  <h2 class="section-title">Decisões recentes</h2>
  ${decided.length ? `<div class="grid grid-2">${decided.map((s) => saleCardHtml(s, { actions: false })).join("")}</div>`
    : emptyState("Nenhuma decisão ainda", "Quando o administrativo aprovar ou devolver a primeira venda, a decisão aparece aqui com o histórico.", "administrativo", ctaTab("vendas", "Ver as vendas"))}`;
}
/* Estado digitado na conferência ao abrir a ficha, por venda:
   checklist, código, assembleia e motivo voltam como estavam ao
   fechar a ficha. Abrir a conferência pela fila começa do zero. */
const reviewDrafts = new Map();
/* Fotografia dos documentos fixados (categoria -> id): se um
   documento é trocado/excluído depois de marcado como conferido
   (no modal ou na ficha), o item correspondente desmarca — aprovar
   nunca declara conferido documento que mudou depois. */
function docFingerprint(leadId) {
  const out = {};
  for (const cat of DOC_CATEGORIES) {
    const doc = leadId ? docOf(leadId, cat.key) : null;
    out[cat.key] = doc ? String(doc.id) + "|" + String(doc.uploadedAt || "") : "";
  }
  return out;
}
function reviewItemsHtml(sale) {
  const hasAudio = !!(sale.leadId && docOf(sale.leadId, "pre_checagem"));
  const hasReceipt = !!(sale.leadId && docOf(sale.leadId, "comprovante_pagamento"));
  const missingDocs = sale.leadId ? missingRequiredDocs(sale.leadId) : [];
  return [
    ["docs", "Documentação conferida (obrigatório p/ aprovar)",
      missingDocs.length
        ? "Faltando fixar: " + missingDocs.map((c) => c.label.toLowerCase()).join(", ") + ". Sem a documentação obrigatória completa não aprova."
        : "Os 4 documentos obrigatórios estão fixados abaixo. Abra e confira um a um."],
    ["payment", "Pagamento conferido (obrigatório p/ aprovar)", "O pagamento combinado foi realmente feito."],
    ["receipt", "Comprovante de pagamento conferido (obrigatório p/ aprovar)",
      hasReceipt ? "Comprovante fixado abaixo: abra e confira se está legível."
        : "Comprovante ainda não fixado: sem ele não aprova."],
    ["preCheck", "Pré-checagem (áudio fixado no cliente)",
      hasAudio ? "Áudio fixado abaixo: ouça para conferir."
        : "Áudio ainda não fixado. Dá para aprovar sem ele, mas o alerta âmbar continua até ser fixado (costuma chegar 2 a 4 dias depois do contrato)."]
  ];
}
function reopenReviewAfterFicha(saleId) {
  const sale = saleById(saleId);
  if (!sale || sale.status !== "aguardando") {
    reviewDrafts.delete(saleId);
    toast("Esta venda não está mais aguardando conferência, então a conferência não foi reaberta.", true);
    return;
  }
  reviewModal(sale, { restoreDraft: true });
}
function reviewModal(sale, opts) {
  opts = opts || {};
  const draft = opts.restoreDraft ? reviewDrafts.get(sale.id) : null;
  if (!opts.restoreDraft) reviewDrafts.delete(sale.id);
  const lead = leadById(sale.leadId);
  const hasAudio = !!(sale.leadId && docOf(sale.leadId, "pre_checagem"));
  const items = reviewItemsHtml(sale);
  /* Rascunho restaurado (volta da ficha): item marcado só volta
     marcado se o documento conferido continua o mesmo. */
  const draftChecklist = (() => {
    const base = draft && draft.checklist ? { ...draft.checklist } : {};
    if (!draft || !sale.leadId) return base;
    const now = docFingerprint(sale.leadId);
    const before = draft.docFingerprint || {};
    const requiredChanged = DOC_CATEGORIES.some((cat) =>
      cat.required && before[cat.key] !== now[cat.key]);
    if (requiredChanged || missingRequiredDocs(sale.leadId).length) base.docs = false;
    if (before.comprovante_pagamento !== now.comprovante_pagamento
      || !docOf(sale.leadId, "comprovante_pagamento")) base.receipt = false;
    return base;
  })();
  const root = openModal("Conferir venda", (lead ? lead.name : "Cliente") + " · " + fmtMoney(sale.value) + " · vendedor " + sellerName(sale.sellerId),
    `<div class="review-detail"><dl class="kv" style="margin-top:0">
      <div><dt>Segmento</dt><dd>${esc(SEGMENTS[sale.segment] || sale.segment || "—")}</dd></div>
      <div><dt>Grupo / Cota / Código</dt><dd>${esc(sale.group || "—")} / ${esc(sale.quota || "—")} / ${saleCodeLabel(sale.code) ? `<strong class="sale-code">${esc(saleCodeLabel(sale.code))}</strong>` : "—"}</dd></div>
      <div><dt>Administradora</dt><dd>${esc(sale.administradoraId && admById(sale.administradoraId) ? admById(sale.administradoraId).name : "—")}</dd></div>
      <div><dt>Data</dt><dd>${fmtDate(sale.date)}</dd></div>
      <div><dt>Carta total / contratada</dt><dd>${fmtMoney(sale.value)}</dd></div>
      <div><dt>Carta líquida (cliente pega)</dt><dd><strong class="sale-net">${saleNetCredit(sale) == null ? "—" : fmtMoney(saleNetCredit(sale))}</strong></dd></div>
      <div><dt>Lance embutido</dt><dd>${sale.bidPercent ? fmtPct(sale.bidPercent) + " · " + fmtMoney(sale.bidValue) : "—"}</dd></div>
      <div><dt>Entrada</dt><dd>${sale.entryValue == null ? "—" : fmtMoney(sale.entryValue)}</dd></div>
      <div><dt>Parcelas</dt><dd>${fmtMoney(sale.installmentOriginal)} → ${fmtMoney(sale.installmentReduced)}</dd></div>
      <div><dt>Pré-checagem</dt><dd id="rv-precheck-status">${hasAudio ? "Áudio fixado" : "Pendente (alerta ativo)"}</dd></div>
    </dl>
    ${sale.leadId ? `<div class="record-actions" style="margin-top:12px">
      <button type="button" class="btn btn-royal btn-sm" id="rv-ficha">Abrir ficha cadastral</button>
      <span class="small muted">Guia da SS Capital Prime para preencher junto à administradora.</span>
    </div>` : ""}</div>
    ${sale.leadId ? `<div class="form-section" style="margin-top:18px">Documentos fixados no cliente</div>
    <div id="rv-docs-panel">${docsPanelHtml(sale.leadId)}</div>` : ""}
    <form id="review-form" novalidate>
      <div class="form-section" style="margin-top:18px">Código e assembleia — lançamento automático no borderô</div>
      <div class="form-grid">
        ${field("Código da venda (obrigatório p/ aprovar)", `<select id="rv-code"><option value="">Selecione o código…</option>${[1,2,3,4,5,6,7].map((c) => `<option value="${c}" ${Number(draft ? draft.code : sale.code) === c ? "selected" : ""}>${esc(saleCodeLabel(c))}</option>`).join("")}</select>`, { id: "rv-code" })}
        ${field("Data da assembleia", `<input type="date" id="rv-assembly-date" value="${esc(draft ? draft.assemblyDate : assemblyOfSale(sale).date || "")}">`, { id: "rv-assembly-date" })}
      </div>
      <div class="checklist">
        <label class="check-line"><input type="checkbox" id="rv-assembly-confirmed"${(draft ? draft.assemblyConfirmed : assemblyConfirmedSale(sale)) ? " checked" : ""}><span><strong>Assembleia já passou e cliente checado</strong><small>Aprovando, a comissão lança automática no borderô da semana. Sem confirmar a assembleia, entra como prevista/aguardando assembleia; confirmando com a data, já fica pronta para enviar.</small></span></label>
      </div>
      <div class="form-section" style="margin-top:18px">Lista de conferência</div>
      <div class="checklist">
        ${items.map(([key, label, help]) => `<label class="check-line">
          <input type="checkbox" id="rv-${key}"${key === "preCheck" ? (hasAudio ? " checked disabled" : " disabled") : draftChecklist[key] ? " checked" : ""}><span><strong>${esc(label)}</strong><small data-review-help="${key}">${esc(help)}</small></span></label>`).join("")}
      </div>
      ${field("Motivo da devolução (obrigatório ao devolver)", `<textarea id="rv-reason" placeholder="Ex.: falta o comprovante de renda; corrigir o valor da entrada…">${esc(draft ? draft.reason : "")}</textarea>`, { id: "rv-reason", full: true })}
      <div id="form-error" style="margin-top:14px"></div>
      <div class="modal-actions">
        <button type="button" class="btn btn-danger" id="rv-return">Devolver ao vendedor</button>
        <button type="submit" class="btn btn-gold">Aprovar venda ✓</button>
      </div>
    </form>`, { wide: true });
  const checklist = () => ({
    docs: $("#rv-docs", root).checked, preCheck: $("#rv-preCheck", root).checked,
    payment: $("#rv-payment", root).checked, receipt: $("#rv-receipt", root).checked
  });
  /* Documento mexeu no modal (enviar/gravar/excluir): checklist e
     textos de ajuda acompanham na hora, preservando o marcado dos
     itens não afetados; o item do documento trocado/excluído
     desmarca p/ conferir de novo. */
  let reviewDocBaseline = docFingerprint(sale.leadId);
  const syncReviewChecklist = (category) => {
    const freshSale = saleById(sale.id) || sale;
    for (const [key, , help] of reviewItemsHtml(freshSale)) {
      const helpEl = $(`[data-review-help="${key}"]`, root);
      if (helpEl) helpEl.textContent = help;
    }
    const audioNow = !!(sale.leadId && docOf(sale.leadId, "pre_checagem"));
    const preCheckEl = $("#rv-preCheck", root);
    if (preCheckEl) { preCheckEl.checked = audioNow; preCheckEl.disabled = true; }
    const statusEl = $("#rv-precheck-status", root);
    if (statusEl) statusEl.textContent = audioNow ? "Áudio fixado" : "Pendente (alerta ativo)";
    const cat = DOC_CATEGORIES.find((c) => c.key === category);
    if (cat && cat.required) $("#rv-docs", root).checked = false;
    if (category === "comprovante_pagamento") $("#rv-receipt", root).checked = false;
    /* Sem categoria (momento de aprovar): compara com a fotografia
       de quando o modal abriu/última sincronização — troca feita
       por fora do modal também desmarca o item afetado. */
    if (!category && sale.leadId) {
      const now = docFingerprint(sale.leadId);
      if (DOC_CATEGORIES.some((c) => c.required
        && reviewDocBaseline[c.key] !== now[c.key]))
        $("#rv-docs", root).checked = false;
      if (reviewDocBaseline.comprovante_pagamento !== now.comprovante_pagamento)
        $("#rv-receipt", root).checked = false;
    }
    reviewDocBaseline = docFingerprint(sale.leadId);
    if (sale.leadId && missingRequiredDocs(sale.leadId).length)
      $("#rv-docs", root).checked = false;
    if (sale.leadId && !docOf(sale.leadId, "comprovante_pagamento"))
      $("#rv-receipt", root).checked = false;
  };
  const decide = async (decision) => {
    const reason = $("#rv-reason", root).value.trim();
    const list = checklist();
    if (decision === "devolvida" && !reason) {
      $("#form-error", root).innerHTML = formErrorHtml(new Error("Escreva o motivo da devolução para o vendedor saber o que corrigir."));
      $("#rv-reason", root).focus();
      return;
    }
    if (decision === "aprovada") {
      /* Reconfere o estado atual: documento trocado/excluído depois
         de marcado não é declarado conferido. */
      syncReviewChecklist(null);
      const fresh = checklist();
      list.docs = fresh.docs; list.receipt = fresh.receipt; list.preCheck = fresh.preCheck;
      if (sale.leadId && missingRequiredDocs(sale.leadId).length) {
        $("#form-error", root).innerHTML = formErrorHtml(new Error("Falta documentação obrigatória fixada no cliente. Fixe os 4 documentos, confira e marque a lista de novo para aprovar."));
        return;
      }
      if (sale.leadId && !docOf(sale.leadId, "comprovante_pagamento")) {
        $("#form-error", root).innerHTML = formErrorHtml(new Error("O comprovante de pagamento não está fixado no cliente. Fixe o comprovante, confira e marque a lista de novo para aprovar."));
        return;
      }
    }
    if (decision === "aprovada" && !(list.docs && list.payment && list.receipt)) {
      $("#form-error", root).innerHTML = formErrorHtml(new Error("Para aprovar, confirme na lista de conferência: documentação conferida, pagamento conferido e comprovante de pagamento conferido."));
      return;
    }
    const code = $("#rv-code", root).value ? Number($("#rv-code", root).value) : null;
    const assemblyDate = $("#rv-assembly-date", root).value || "";
    const assemblyConfirmed = $("#rv-assembly-confirmed", root).checked;
    if (decision === "aprovada" && !code) {
      $("#form-error", root).innerHTML = formErrorHtml(new Error("Selecione o código da venda (Código 1 a 7): é ele que lança a comissão automática no borderô."));
      $("#rv-code", root).focus();
      return;
    }
    if (decision === "aprovada" && assemblyConfirmed && !assemblyDate) {
      $("#form-error", root).innerHTML = formErrorHtml(new Error("Informe a data da assembleia para confirmar que ela já passou, ou desmarque a confirmação."));
      $("#rv-assembly-date", root).focus();
      return;
    }
    const buttons = $$("#review-form button", root);
    const submitBtn = $("#review-form [type=submit]", root);
    const returnBtn = $("#rv-return", root);
    const submitLabel = submitBtn.innerHTML, returnLabel = returnBtn.innerHTML;
    buttons.forEach((b) => { b.disabled = true; }); /* sem duplo disparo */
    (decision === "aprovada" ? submitBtn : returnBtn).textContent =
      decision === "aprovada" ? "Aprovando…" : "Devolvendo…";
    if (decision === "aprovada") unlockCelebrationSound(); /* dentro do clique */
    const before = D();
    try {
      const reviewed = await post("/api/sales/" + sale.id + "/review",
        { decision, reason, checklist: list, code, assemblyDate, assemblyConfirmed });
      reviewDrafts.delete(sale.id);
      closeModal(); await refresh(true);
      if (decision === "aprovada") {
        toast(assemblyConfirmed
          ? "Venda aprovada e assembleia confirmada! Borderô lançado automático e pronto para enviar."
          : "Venda aprovada! Borderô lançado automático na semana, aguardando a assembleia.");
        const cel = (reviewed && reviewed.celebration)
          || saleCelebrationKind(before, D(), sale.sellerId);
        const seller = sellerById(sale.sellerId);
        enqueueCelebration({
          eventId: reviewed && reviewed.celebration ? reviewed.celebration.id : null,
          kind: cel.kind, detail: cel.detail, isTest: false,
          raceSound: (reviewed && reviewed.celebration && reviewed.celebration.raceSound) || cel.raceSound,
          sellerName: sellerName(sale.sellerId), value: sale.value,
          sellerId: sale.sellerId,
          sellerPhoto: (reviewed && reviewed.celebration && reviewed.celebration.sellerPhoto)
            || (seller && seller.photo) || null,
          teamName: (reviewed && reviewed.celebration && reviewed.celebration.teamName)
            || (seller && seller.teamId && teamById(seller.teamId) ? teamById(seller.teamId).name : "")
        });
      }
      else toast("Venda devolvida ao vendedor com o motivo.");
    } catch (e) {
      if (e && e.sessionEnded) return;
      $("#form-error", root).innerHTML = formErrorHtml(e);
      buttons.forEach((b) => { b.disabled = false; });
      submitBtn.innerHTML = submitLabel; returnBtn.innerHTML = returnLabel;
    }
  };
  $("#review-form", root).addEventListener("submit", (ev) => { ev.preventDefault(); decide("aprovada"); });
  $("#rv-return", root).addEventListener("click", () => decide("devolvida"));
  const rvDocsPanel = $("#rv-docs-panel", root);
  if (rvDocsPanel && sale.leadId)
    wireDocsPanel(rvDocsPanel, sale.leadId, {
      onChange: (category) => syncReviewChecklist(category),
    });
  const fichaBtn = $("#rv-ficha", root);
  if (fichaBtn) fichaBtn.addEventListener("click", () => {
    /* Guarda o que foi digitado e troca de modal direto, sem pedir
       "descartar alterações" da conferência: ao fechar a ficha
       (Fechar, X, fundo, Esc ou descartar), a conferência reabre
       com tudo restaurado. preCheck é derivado do áudio fixado. */
    reviewDrafts.set(sale.id, {
      checklist: {
        docs: $("#rv-docs", root).checked,
        payment: $("#rv-payment", root).checked,
        receipt: $("#rv-receipt", root).checked
      },
      code: $("#rv-code", root).value ? Number($("#rv-code", root).value) : null,
      assemblyDate: $("#rv-assembly-date", root).value || "",
      assemblyConfirmed: $("#rv-assembly-confirmed", root).checked,
      reason: $("#rv-reason", root).value,
      docFingerprint: docFingerprint(sale.leadId)
    });
    fichaModal(sale.leadId, sale.id, { fromReview: true });
  });
  /* Estado restaurado é o ponto de partida: fechar sem mexer não
     pede "descartar alterações". */
  refreshModalSnapshot();
}

/* Confirmar a assembleia depois da aprovação: libera o borderô
   pronto para enviar (antes fica previsto/aguardando assembleia). */
function assemblyModal(sale) {
  if (!sale) return;
  const lead = leadById(sale.leadId);
  const a = assemblyOfSale(sale);
  const root = openModal("Confirmar assembleia",
    (lead ? lead.name : "Cliente") + " · Grupo " + (sale.group || "—") + " · Cota " + (sale.quota || "—")
      + (saleCodeLabel(sale.code) ? " · " + saleCodeLabel(sale.code) : ""),
    `<p class="muted" style="margin-top:0">A venda já lançou automática no borderô da semana como prevista. Confirmando a data em que a assembleia passou e o cliente foi checado, o borderô fica <strong>pronto para enviar</strong>.</p>
    <form id="assembly-form" novalidate><div class="form-grid">
      ${field("Data da assembleia", `<input type="date" id="asm-date" value="${esc(a.date || todaySP())}" max="${esc(todaySP())}">`, { id: "asm-date", full: true })}
    </div>
    <div id="form-error" style="margin-top:14px"></div>
    <div class="modal-actions">
      <button type="button" class="btn btn-ghost" data-cancel>Cancelar</button>
      <button type="submit" class="btn btn-gold">Confirmar assembleia ✓</button>
    </div></form>`);
  $("[data-cancel]", root).addEventListener("click", requestCloseModal);
  $("#assembly-form", root).addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const assemblyDate = $("#asm-date", root).value;
    if (!assemblyDate) {
      $("#form-error", root).innerHTML = formErrorHtml(new Error("Informe a data da assembleia."));
      return;
    }
    const submitBtn = $("[type=submit]", root);
    if (submitBtn) { submitBtn.disabled = true; submitBtn.textContent = "Confirmando…"; }
    try {
      await post("/api/sales/" + sale.id + "/assembly",
        { assemblyDate, assemblyConfirmed: true });
      invalidateBordero();
      closeModal(); await refresh(true);
      toast("Assembleia confirmada! Borderô pronto para enviar.");
    } catch (e) {
      if (e && e.sessionEnded) return;
      $("#form-error", root).innerHTML = formErrorHtml(e);
      if (submitBtn) { submitBtn.disabled = false; submitBtn.textContent = "Confirmar assembleia ✓"; }
    }
  });
}

/* ============================================================
   FICHA CADASTRAL — guia do administrativo junto à administradora
   A ficha é da SS Capital Prime: os dados ficam organizados aqui
   para copiar/preencher no sistema da administradora, sem redigitar.
   Gestor e administrativo preenchem qualquer uma; vendedor completa
   a ficha dos próprios clientes (2026-12-22), sem ver a de alheio.
   ============================================================ */
const fichaFieldId = (path) => "ficha-" + path.replace(/[^a-z0-9]+/gi, "-");
function fichaGet(data, path) {
  return path.split(".").reduce((obj, key) => (obj == null ? null : obj[key]), data);
}
function fichaSections(data) {
  const sale = data.sale;
  const saleOrLead = (key) => (sale ? "sale." + key : "lead." + key);
  return [
    { title: "Dados pessoais", fields: [
      { path: "lead.name", label: "Nome completo", type: "text" },
      { path: "lead.cpf", label: "CPF", type: "cpf" },
      { path: "lead.rg", label: "RG", type: "text" },
      { path: "lead.rgIssuer", label: "Órgão emissor do RG", type: "text" },
      { path: "lead.birthDate", label: "Data de nascimento", type: "date" },
      { path: "lead.maritalStatus", label: "Estado civil", type: "select", options: MARITAL },
      { path: "lead.profession", label: "Profissão", type: "text" },
      { path: "lead.monthlyIncome", label: "Renda mensal (R$)", type: "money" }
    ] },
    { title: "Contato e endereço", fields: [
      { path: "lead.phone", label: "Telefone / WhatsApp", type: "phone" },
      { path: "lead.email", label: "E-mail", type: "email" },
      { path: "lead.address", label: "Endereço", type: "text" },
      { path: "lead.addressNumber", label: "Número", type: "text" },
      { path: "lead.addressComplement", label: "Complemento", type: "text" },
      { path: "lead.neighborhood", label: "Bairro", type: "text" },
      { path: "lead.city", label: "Cidade", type: "text" },
      { path: "lead.state", label: "UF", type: "text" },
      { path: "lead.zipCode", label: "CEP", type: "zip" }
    ] },
    { title: "Cônjuge", fields: [
      { path: "lead.spouse.name", label: "Nome do cônjuge", type: "text" },
      { path: "lead.spouse.cpf", label: "CPF do cônjuge", type: "cpf" },
      { path: "lead.spouse.rg", label: "RG do cônjuge", type: "text" },
      { path: "lead.spouse.birthDate", label: "Nascimento do cônjuge", type: "date" },
      { path: "lead.spouse.phone", label: "Telefone do cônjuge", type: "phone" },
      { path: "lead.spouse.email", label: "E-mail do cônjuge", type: "email" }
    ] },
    { title: "Dados da venda", fields: [
      { path: "seller.name", label: "Vendedor responsável", type: "readonly" },
      { path: saleOrLead("administradoraId"), label: "Administradora", type: "adm" },
      { path: saleOrLead("segment"), label: "Segmento", type: "select", options: SEGMENTS },
      { path: "lead.credit", label: "Crédito desejado (R$)", type: "money" },
      { path: "lead.source", label: "Captação", type: "select", options: SOURCES },
      { path: "lead.referredByName", label: "Indicado por", type: "text" },
      ...(sale ? [
        { path: "sale.value", label: "Carta total / contratada (R$)", type: "money", highlight: true },
        { path: "sale.netCredit", label: "Carta líquida que o cliente pega (R$)", type: "money", highlight: true },
        { path: "sale.code", label: "Código (COD)", type: "code", highlight: true },
        { path: "sale.group", label: "Grupo", type: "text" },
        { path: "sale.quota", label: "Cota", type: "text" },
        { path: "sale.bidPercent", label: "Lance embutido (%)", type: "percent" },
        { path: "sale.bidValue", label: "Valor do lance embutido", type: "readonly", format: "money" },
        { path: "sale.entryValue", label: "Valor de entrada (R$)", type: "money" },
        { path: "sale.installmentOriginal", label: "Parcela original (R$)", type: "money" },
        { path: "sale.installmentReduced", label: "Parcela reduzida (R$)", type: "money" },
        { path: "sale.date", label: "Data da venda", type: "date" },
        { path: "sale.status", label: "Situação no CRM", type: "readonly", format: "saleStatus" }
      ] : [
        { path: "lead.group", label: "Grupo", type: "text" },
        { path: "lead.quota", label: "Cota", type: "text" }
      ])
    ] },
    { title: "Observações", fields: [
      { path: "lead.notes", label: "Observações", type: "textarea", full: true }
    ] }
  ];
}
function fichaDisplay(field, raw) {
  if (raw == null || raw === "") return "";
  if (field.type === "money" || field.format === "money") return fmtMoney(raw);
  if (field.type === "cpf") return maskCpf(raw);
  if (field.type === "phone") return maskPhone(raw);
  if (field.type === "zip") {
    const d = onlyDigits(raw);
    return d.length === 8 ? d.slice(0, 5) + "-" + d.slice(5) : String(raw);
  }
  if (field.type === "date") return fmtDate(raw);
  if (field.type === "percent") return fmtPct(raw);
  if (field.type === "select") return (field.options && field.options[raw]) || String(raw);
  if (field.type === "adm") {
    const adm = admById(raw);
    return adm ? adm.name : String(raw);
  }
  if (field.format === "saleStatus") return (SALE_STATUS[raw] || [raw])[0];
  if (field.type === "code") return saleCodeLabel(raw);
  return String(raw);
}
function fichaInputHtml(field, data) {
  const id = fichaFieldId(field.path);
  const raw = fichaGet(data, field.path);
  if (!data.canEdit || field.type === "readonly") {
    const display = fichaDisplay(field, raw);
    return `<div class="ficha-value${display ? "" : " empty"}" id="${id}">${esc(display || "Não informado")}</div>`;
  }
  if (field.type === "code")
    return `<select id="${id}" data-ficha-path="${esc(field.path)}" aria-label="Código da tabela, de Código 1 a Código 7">${saleCodeOptions(raw)}</select>`;
  if (field.type === "select")
    return `<select id="${id}" data-ficha-path="${esc(field.path)}">${optionsHtml(field.options, raw || "")}</select>`;
  if (field.type === "adm")
    return `<select id="${id}" data-ficha-path="${esc(field.path)}">${admOptions(raw)}</select>`;
  if (field.type === "textarea")
    return `<textarea id="${id}" data-ficha-path="${esc(field.path)}" placeholder="Combinados, prazos, detalhes para a administradora…">${esc(raw || "")}</textarea>`;
  if (field.type === "money")
    return `<input id="${id}" data-ficha-path="${esc(field.path)}" data-mask="money" value="${esc(moneyInputValue(raw))}" placeholder="0,00" autocomplete="off">`;
  if (field.type === "date")
    return `<input id="${id}" data-ficha-path="${esc(field.path)}" type="date" value="${esc(raw ? String(raw).slice(0, 10) : "")}">`;
  if (field.type === "cpf")
    return `<input id="${id}" data-ficha-path="${esc(field.path)}" data-mask="cpf" value="${esc(maskCpf(raw))}" placeholder="000.000.000-00">`;
  if (field.type === "phone")
    return `<input id="${id}" data-ficha-path="${esc(field.path)}" data-mask="phone" value="${esc(maskPhone(raw))}" placeholder="(94) 99999-9999">`;
  if (field.type === "percent")
    return `<input id="${id}" data-ficha-path="${esc(field.path)}" type="number" min="0" max="100" step="0.1" value="${raw == null ? "" : esc(raw)}" placeholder="Ex.: 30">`;
  if (field.type === "zip")
    return `<input id="${id}" data-ficha-path="${esc(field.path)}" inputmode="numeric" value="${esc(fichaDisplay(field, raw))}" placeholder="00000-000">`;
  return `<input id="${id}" data-ficha-path="${esc(field.path)}" type="${field.type === "email" ? "email" : "text"}" value="${esc(raw || "")}">`;
}
function fichaCurrentDisplay(root, data, field) {
  const el = $("#" + fichaFieldId(field.path), root);
  if (!el || el.tagName === "DIV") return fichaDisplay(field, fichaGet(data, field.path));
  if (field.type === "money") return el.value ? fmtMoney(parseMoney(el.value)) : "";
  if (field.type === "select" || field.type === "adm" || field.type === "code")
    return el.options[el.selectedIndex] ? el.options[el.selectedIndex].textContent.trim() : "";
  if (field.type === "date") return el.value ? fmtDate(el.value) : "";
  if (field.type === "percent") return el.value ? fmtPct(parseFloat(el.value.replace(",", "."))) : "";
  return el.value.trim();
}
function fichaText(root, data) {
  const lines = [
    "FICHA CADASTRAL — SS CAPITAL PRIME",
    "Cliente: " + (fichaCurrentDisplay(root, data, { path: "lead.name", type: "text" }) || "—"),
    ""
  ];
  for (const section of fichaSections(data)) {
    lines.push(section.title.toUpperCase());
    for (const field of section.fields)
      lines.push(field.label + ": " + (fichaCurrentDisplay(root, data, field) || "Não informado"));
    lines.push("");
  }
  lines.push("DOCUMENTOS E LISTA DE CONFERÊNCIA");
  for (const doc of data.documents || [])
    lines.push(doc.label + ": " + (doc.status === "fixado" ? "Fixado no cliente"
      : doc.status === "pendente" ? "Pendente (alerta ativo)" : "Faltando"));
  return lines.join("\n");
}
async function copyText(text, successMsg) {
  if (!text) { toast("Nada para copiar: o campo está vazio.", true); return false; }
  try {
    await navigator.clipboard.writeText(text);
  } catch (e) {
    const area = document.createElement("textarea");
    area.value = text;
    area.style.position = "fixed"; area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand && document.execCommand("copy");
    area.remove();
    if (!ok) { toast("Não consegui copiar automaticamente. Selecione o texto e copie manualmente.", true); return false; }
  }
  if (successMsg) toast(successMsg);
  return true;
}
/* Feedback temporário no próprio botão de copiar: "Copiado ✓". */
function copiedFeedback(btn) {
  if (!btn || btn.dataset.copying) return;
  const original = btn.innerHTML;
  btn.dataset.copying = "1";
  btn.textContent = "Copiado ✓";
  setTimeout(() => { btn.innerHTML = original; delete btn.dataset.copying; }, 1800);
}
function printFicha(root, data) {
  let printRoot = $("#print-root");
  if (!printRoot) {
    printRoot = document.createElement("div");
    printRoot.id = "print-root";
    document.body.appendChild(printRoot);
  }
  const sections = fichaSections(data).map((section) => `
    <h2>${esc(section.title)}</h2>
    <table>${section.fields.map((field) => `<tr${field.highlight ? ' class="print-highlight"' : ""}>
      <th>${esc(field.label)}</th>
      <td>${esc(fichaCurrentDisplay(root, data, field) || "Não informado")}</td></tr>`).join("")}
    </table>`).join("");
  const docs = (data.documents || []).map((doc) => `<tr>
    <th>${esc(doc.label)}</th>
    <td>${doc.status === "fixado" ? "Fixado no cliente" : doc.status === "pendente" ? "Pendente (alerta ativo)" : "Faltando"}</td></tr>`).join("");
  printRoot.innerHTML = `<div class="print-sheet">
    <header><div class="print-logo"><img src="${esc(brandLogoUrl())}" alt="${esc(companyName())}" width="880" height="579"></div>
      <p>Ficha cadastral</p></header>
    <h1>${esc(fichaCurrentDisplay(root, data, { path: "lead.name", type: "text" }) || "Cliente")}</h1>
    <p class="print-sub">Ficha da SS Capital Prime para preenchimento junto à administradora · Emitida em ${esc(fmtDateTime(new Date().toISOString()))}</p>
    ${data.sale && fichaCurrentDisplay(root, data, { path: "sale.code", type: "code" })
      ? `<p class="print-code">${esc(fichaCurrentDisplay(root, data, { path: "sale.code", type: "code" }))}</p>` : ""}
    ${data.sale ? `<p class="print-net">Carta total / contratada: <strong>${esc(fichaCurrentDisplay(root, data, { path: "sale.value", type: "money" }) || "Não informado")}</strong>
      · Carta líquida que o cliente pega: <strong>${esc(fichaCurrentDisplay(root, data, { path: "sale.netCredit", type: "money" }) || "Não informado")}</strong></p>` : ""}
    ${sections}
    <h2>Documentos e lista de conferência</h2>
    <table>${docs}</table>
    <footer>${esc(companyName())} · Realizando sonhos, conquistando você!</footer>
  </div>`;
  document.body.classList.add("printing-ficha");
  const printToken = String(Date.now()) + "-" + Math.random();
  printRoot.dataset.printToken = printToken;
  const cleanup = () => {
    document.body.classList.remove("printing-ficha");
    window.removeEventListener("afterprint", cleanup);
    /* Não deixa ficha com CPF guardada no DOM depois de imprimir. */
    if (printRoot.dataset.printToken === printToken) printRoot.innerHTML = "";
  };
  window.addEventListener("afterprint", cleanup);
  setTimeout(() => { window.print(); setTimeout(cleanup, 600); }, 60);
}
function fichaCollect(root, data) {
  const lead = {}, sale = {};
  const setPath = (obj, path, value) => {
    const parts = path.split(".");
    let cur = obj;
    for (let i = 0; i < parts.length - 1; i++) cur = cur[parts[i]] = cur[parts[i]] || {};
    cur[parts[parts.length - 1]] = value;
  };
  for (const section of fichaSections(data)) {
    for (const field of section.fields) {
      if (field.type === "readonly") continue;
      const el = $("#" + fichaFieldId(field.path), root);
      if (!el || el.tagName === "DIV") continue;
      let value = el.value.trim();
      if (field.type === "money") value = value ? parseMoney(value) : null;
      else if (field.type === "percent") value = value ? parseFloat(value.replace(",", ".")) : null;
      else if (field.type === "code") value = value ? Number(value) : null;
      else if (field.type === "cpf" || field.type === "phone" || field.type === "zip")
        value = onlyDigits(value);
      else if (field.path === "lead.state") value = value.toUpperCase();
      if (field.path.startsWith("lead.")) setPath(lead, field.path.slice(5), value);
      else if (field.path.startsWith("sale.")) setPath(sale, field.path.slice(5), value);
    }
  }
  return { lead, sale, saleId: data.sale ? data.sale.id : null };
}
function renderFicha(root, data) {
  if (!root || !data || !data.lead) return;
  const modalBody = $(".modal-body", root);
  if (!modalBody) return; /* modal fechou enquanto a ficha carregava/salvava */
  const lead = data.lead, sale = data.sale;
  const statusBadge = sale
    ? `<span class="badge ${(SALE_STATUS[sale.status] || ["", "badge-gray"])[1]}">${esc((SALE_STATUS[sale.status] || [sale.status])[0])}</span>`
    : `<span class="badge badge-gray">Sem venda registrada</span>`;
  modalBody.innerHTML = `
  <div class="ficha-hero">
    <div class="who"><strong>${esc(lead.name)}</strong>
      <small>${esc(data.administradora ? data.administradora.name : "Administradora a definir")}
      ${sale && (sale.group || sale.quota) ? " · Grupo " + esc(sale.group || "—") + " · Cota " + esc(sale.quota || "—") : ""}${sale && saleCodeLabel(sale.code) ? " · " + esc(saleCodeLabel(sale.code)) : ""}
      ${data.seller ? " · Vendedor: " + esc(data.seller.name) : ""}</small></div>
    ${sale && saleCodeLabel(sale.code) ? `<span class="ficha-code-badge" title="Código da tabela para preencher na administradora">${esc(saleCodeLabel(sale.code))}</span>` : ""}
    ${sale && saleNetCredit(sale) != null ? `<span class="ficha-net-badge" title="Carta líquida que o cliente pega">Cliente pega ${esc(fmtMoney(saleNetCredit(sale)))}</span>` : ""}
    ${referralBadgeHtml(referralOfSale(sale, lead))}
    ${statusBadge}
  </div>
  <p class="form-note">Ficha da <strong>SS Capital Prime</strong>: use os dados abaixo como guia enquanto preenche no sistema da administradora. Copie campo a campo ou a ficha inteira, sem redigitar.${data.canEdit ? " Complete o que faltar (RG, nascimento, endereço…) e salve: fica guardado no cadastro do cliente." : " Você está vendo a ficha do seu cliente em leitura."}</p>
  ${data.missing && data.missing.length ? `<div class="missing-box" role="alert"><strong>Para a venda ficar completa, ainda falta:</strong>
    <ul>${data.missing.map((m) => `<li>${esc(m)}</li>`).join("")}</ul></div>` : ""}
  ${incomeRuleBoxHtml("ficha-income-rule")}
  <div class="ficha-toolbar">
    <button type="button" class="btn btn-royal btn-sm" data-ficha-copy-all>Copiar ficha inteira</button>
    <button type="button" class="btn btn-ghost btn-sm" data-ficha-print>Imprimir / PDF</button>
    <span class="spacer"></span>
    ${data.canEdit ? `<button type="button" class="btn btn-gold btn-sm" data-ficha-save>Salvar ficha</button>` : ""}
  </div>
  <form id="ficha-form" novalidate>
    ${fichaSections(data).map((section) => `
      <div class="form-section">${esc(section.title)}</div>
      ${section.title === "Cônjuge" && !["casado", "uniao_estavel"].includes(lead.maritalStatus)
        ? `<p class="muted small ficha-note">Preencha se o cliente for casado(a) ou estiver em união estável.</p>` : ""}
      ${section.title === "Dados da venda" && !sale
        ? `<p class="muted small ficha-note">Ainda sem venda registrada: os dados de lance, parcelas e fechamento aparecem aqui quando a venda for fechada.</p>` : ""}
      <div class="ficha-grid">
        ${section.fields.map((field) => `<div class="ficha-field${field.full ? " full" : ""}${field.highlight ? " ficha-field-code" : ""}">
          <label for="${fichaFieldId(field.path)}">${esc(field.label)}</label>
          <div class="ficha-control">${fichaInputHtml(field, data)}
            <button type="button" class="ficha-copy btn-copy" data-ficha-copy="${esc(field.path)}"
              title="Copiar ${esc(field.label)}" aria-label="Copiar ${esc(field.label)}"${fichaDisplay(field, fichaGet(data, field.path)) ? "" : " disabled"}>Copiar</button>
          </div>
        </div>`).join("")}
      </div>`).join("")}
    <div class="form-section">Documentos fixados no cliente</div>
    <p class="muted small ficha-note">Os 4 documentos obrigatórios travam a finalização da venda; o comprovante de pagamento é obrigatório para aprovar; o áudio da pré-checagem não trava, mas o alerta âmbar continua até fixar. Arquivo só abre com login e permissão.</p>
    <div id="ficha-docs">${docsPanelHtml(lead.id)}</div>
    <div id="form-error" style="margin-top:16px"></div>
    <div class="modal-actions">
      <button type="button" class="btn btn-ghost" data-ficha-close>Fechar</button>
      <button type="button" class="btn btn-royal" data-ficha-copy-all>Copiar ficha inteira</button>
      <button type="button" class="btn btn-ghost" data-ficha-print>Imprimir / PDF</button>
      ${data.canEdit ? `<button type="submit" class="btn btn-gold">Salvar ficha</button>` : ""}
    </div>
  </form>`;
  bindMasks(root);
  const fichaDocs = $("#ficha-docs", root);
  if (fichaDocs) wireDocsPanel(fichaDocs, lead.id);
  const fieldByPath = {};
  fichaSections(data).forEach((s) => s.fields.forEach((f) => { fieldByPath[f.path] = f; }));
  const syncCopyButtons = () => $$("[data-ficha-copy]", root).forEach((btn) => {
    const field = fieldByPath[btn.dataset.fichaCopy];
    btn.disabled = !fichaCurrentDisplay(root, data, field);
  });
  $$("[data-ficha-copy]", root).forEach((btn) => btn.addEventListener("click", async () => {
    const field = fieldByPath[btn.dataset.fichaCopy];
    if (await copyText(fichaCurrentDisplay(root, data, field), null)) copiedFeedback(btn);
  }));
  $$("[data-ficha-copy-all]", root).forEach((btn) => btn.addEventListener("click", async () => {
    if (await copyText(fichaText(root, data), "Ficha inteira copiada. É só colar onde precisar."))
      copiedFeedback(btn);
  }));
  const fichaForm = $("#ficha-form", root);
  /* Carta líquida automática na ficha: mudar carta total ou lance recalcula
     na hora, salvo se o líquido foi editado manualmente (aqui ou antes). */
  let fichaNetManual = !!(sale && sale.netCreditManual);
  const fichaAutoNet = () => {
    const valueEl = $("#" + fichaFieldId("sale.value"), root);
    const bidEl = $("#" + fichaFieldId("sale.bidPercent"), root);
    if (!valueEl || !bidEl) return null;
    return autoNetCredit(parseMoney(valueEl.value),
      parseFloat(String(bidEl.value).replace(",", ".")) || 0);
  };
  if (fichaForm && sale) {
    fichaForm.addEventListener("input", (ev) => {
      const path = ev.target && ev.target.dataset ? ev.target.dataset.fichaPath : "";
      if (path === "sale.netCredit") {
        const typed = ev.target.value ? parseMoney(ev.target.value) : null;
        fichaNetManual = typed !== null && typed !== fichaAutoNet();
      } else if ((path === "sale.value" || path === "sale.bidPercent") && !fichaNetManual) {
        const netEl = $("#" + fichaFieldId("sale.netCredit"), root);
        if (netEl && netEl.tagName === "INPUT") netEl.value = moneyInputValue(fichaAutoNet());
      }
    });
  }
  const fichaMoneyNow = (path) => {
    const el = $("#" + fichaFieldId(path), root);
    if (el && el.tagName === "INPUT") return el.value.trim() ? parseMoney(el.value) : null;
    const raw = fichaGet(data, path);
    return raw == null ? null : Number(raw);
  };
  const updateFichaIncomeRule = () => paintIncomeRule(
    $("#ficha-income-rule", root),
    incomeRuleCalc(fichaMoneyNow("lead.monthlyIncome"),
      fichaMoneyNow("sale.installmentOriginal"),
      fichaMoneyNow("sale.installmentReduced")),
    sale && sale.incomeRuleException);
  if (fichaForm) {
    fichaForm.addEventListener("input", syncCopyButtons);
    fichaForm.addEventListener("change", syncCopyButtons);
    fichaForm.addEventListener("input", updateFichaIncomeRule);
    fichaForm.addEventListener("change", updateFichaIncomeRule);
  }
  updateFichaIncomeRule();
  syncCopyButtons();
  $$("[data-ficha-print]", root).forEach((btn) => btn.addEventListener("click", () => printFicha(root, data)));
  $("[data-ficha-close]", root).addEventListener("click", requestCloseModal);
  const save = async (btn) => {
    const modalEl = $(".modal", root);
    const errBox = $("#form-error", root);
    const btnLabel = btn ? btn.innerHTML : "";
    if (btn) { btn.disabled = true; btn.setAttribute("aria-busy", "true"); btn.textContent = "Salvando…"; }
    if (errBox) errBox.innerHTML = "";
    try {
      const saved = await put("/api/leads/" + lead.id + "/ficha", fichaCollect(root, data));
      await refresh(true);
      /* Modal fechou (ou trocou) durante a chamada: a ficha salvou do
         mesmo jeito, só não desenha por cima de outra tela. */
      if (modalEl && modalEl.isConnected) renderFicha(root, saved);
      toast(saved.reopenedReview
        ? "Ficha salva. Como um dado crítico da venda aprovada mudou, ela voltou para conferência do administrativo."
        : "Ficha cadastral salva no cadastro do cliente.");
    } catch (e) {
      if (errBox && errBox.isConnected) {
        errBox.innerHTML = formErrorHtml(e);
        errBox.scrollIntoView({ block: "nearest", behavior: "smooth" });
      } else toast(userErrorMessage(e), true);
      if (btn) { btn.disabled = false; btn.removeAttribute("aria-busy"); btn.innerHTML = btnLabel; }
    }
  };
  $$("[data-ficha-save]", root).forEach((btn) =>
    btn.addEventListener("click", () => save(btn)));
  $("#ficha-form", root).addEventListener("submit", (ev) => {
    ev.preventDefault();
    save($("[type=submit]", root));
  });
  refreshModalSnapshot(); /* ficha carregada/salva = novo estado inicial */
}
async function fichaModal(leadId, saleId, opts) {
  opts = opts || {};
  if (!leadId) { toast("Cliente não encontrado para abrir a ficha.", true); return; }
  const root = openModal("Ficha cadastral",
    "Dados do cliente organizados para preencher junto à administradora, sem redigitar.",
    `<div class="empty" style="padding:34px 18px"><strong>Carregando a ficha…</strong>
     <p>Buscando os dados do cliente e da venda.</p></div>`, { wide: true });
  if (opts.fromReview && saleId)
    modalCloseHook = () => reopenReviewAfterFicha(saleId);
  const modalEl = $(".modal", root);
  try {
    const data = await api("/api/leads/" + encodeURIComponent(leadId) + "/ficha"
      + (saleId ? "?saleId=" + encodeURIComponent(saleId) : ""));
    if (!modalEl || !modalEl.isConnected) return; /* fechou/trocou carregando */
    if (data.sale && data.sale.netCredit == null) data.sale.netCredit = saleNetCredit(data.sale);
    renderFicha(root, data);
  } catch (e) {
    if (!modalEl || !modalEl.isConnected) return;
    const modalBody = $(".modal-body", root);
    if (!modalBody) return;
    modalBody.innerHTML = formErrorHtml(e)
      + `<div class="modal-actions"><button class="btn btn-ghost" data-ficha-close>Fechar</button></div>`;
    refreshModalSnapshot();
    const closeBtn = $("[data-ficha-close]", root);
    if (closeBtn) closeBtn.addEventListener("click", requestCloseModal);
  }
}

/* ============================================================
   COMISSÕES
   Nasce na aprovação do administrativo, pelo percentual da
   administradora + código 1–7 sobre a carta total ou líquida.
   Gestor cadastra os percentuais (começam em branco, nenhum
   número inventado); administrativo acompanha e marca recebida/
   paga; vendedor vê só as próprias. Venda de teste não gera.
   Modo TV não mostra comissão nenhuma.
   ============================================================ */
const COMMISSION_STATUS = {
  a_receber: ["A receber", "badge-warn"],
  recebida: ["Recebida · a pagar ao vendedor", "badge-royal"],
  paga: ["Paga ao vendedor", "badge-ok"],
  cancelada: ["Cancelada", "badge-bad"]
};
const INSTALLMENT_STATUS = {
  prevista: ["Prevista", "badge-warn"],
  recebida: ["Recebida · a pagar", "badge-royal"],
  paga: ["Paga ao vendedor", "badge-ok"],
  cancelada: ["Cancelada", "badge-bad"]
};
const COMMISSION_BASE_LABEL = { total: "Carta total", liquida: "Carta líquida" };
const PERCENT_FMT = new Intl.NumberFormat("pt-BR", { maximumFractionDigits: 4 });
const fmtPercent = (v) => v == null ? "—" : PERCENT_FMT.format(Number(v) || 0) + "%";
const percentInputValue = (v) => v == null ? "" : PERCENT_FMT.format(Number(v) || 0);
function parsePercent(text) {
  const raw = String(text || "").trim().replace(/%/g, "").trim();
  if (!raw) return null;
  const normalized = raw.includes(",") ? raw.replace(/\./g, "").replace(",", ".") : raw;
  const n = Number(normalized);
  return Number.isFinite(n) ? n : NaN;
}
/* Cronograma digitado: "3,00; 0,10; 0,20" -> [3, 0.1, 0.2]. */
function parseSchedule(text) {
  const raw = String(text || "").trim();
  if (!raw) return [];
  return raw.split(/[;\s]+/).filter(Boolean).map((part) => parsePercent(part));
}
const scheduleInputValue = (list) => (list || []).map(percentInputValue).join("; ");
const scheduleSum = (list) => Math.round((list || [])
  .reduce((t, v) => t + (Number(v) || 0), 0) * 10000) / 10000;
const commissionById = (id) => (D().commissions || []).find((c) => c.id === id) || null;
/* Imposto do CNPJ: administradora paga a comissão MENOS o imposto
   (padrão 6%, editável por administradora; 0 = sem desconto).
   amount continua sendo a BRUTA; líquida é o que entra em caixa.
   Não altera premiação/salário do vendedor. */
const DEFAULT_TAX_PERCENT = 6;
const taxPercentOf = (cfgOrCommission) => {
  const n = cfgOrCommission ? Number(cfgOrCommission.taxPercent) : NaN;
  return Number.isFinite(n) && n >= 0 && n <= 100 ? n : DEFAULT_TAX_PERCENT;
};
const taxOfAmount = (amount, taxPercent) => amount == null ? null
  : Math.round(amount * taxPercentOf({ taxPercent }) ) / 100;
const grossOf = (x) => x == null ? null
  : (x.grossAmount != null ? x.grossAmount : x.amount);
const taxOf = (x) => x == null || grossOf(x) == null ? null
  : (x.taxAmount != null ? x.taxAmount : taxOfAmount(grossOf(x), x.taxPercent));
const netOf = (x) => x == null || grossOf(x) == null ? null
  : (x.netAmount != null ? x.netAmount
    : Math.round((grossOf(x) - taxOf(x)) * 100) / 100);
function commissionTeamId(c) {
  if (c.teamId) return c.teamId;
  const seller = sellerById(c.sellerId);
  return seller ? seller.teamId : null;
}
/* Rascunho da grade de comissão em memória, por administradora:
   o que o gestor digita sobrevive a troca de aba, filtro, mês e
   festa ao vivo (re-render), com selo "Não salvo" no cartão. Só
   some ao salvar, descartar, voltar os valores ao original, sair
   do CRM ou fechar/recarregar a página. Valores como digitados. */
const commissionDrafts = new Map();
function commissionSavedValues(cfg) {
  cfg = cfg || {};
  const schedules = {};
  for (const code of [1, 2, 3, 4, 5, 6, 7])
    schedules[code] = scheduleInputValue((cfg.schedules || {})[code] || []);
  return {
    base: cfg.base === "liquida" ? "liquida" : "total",
    periodicity: cfg.periodicity === "semanal" ? "semanal" : "mensal",
    tax: percentInputValue(taxPercentOf(cfg)),
    awardMin: cfg.award && cfg.award.minSold != null
      ? maskMoneyValue(String(Math.round(cfg.award.minSold * 100))) : "",
    awardWage: cfg.award && cfg.award.minimumWage != null
      ? maskMoneyValue(String(Math.round(cfg.award.minimumWage * 100))) : "",
    awardPercent: cfg.award && cfg.award.awardPercent != null
      ? percentInputValue(cfg.award.awardPercent) : "",
    awardLinear: cfg.award && cfg.award.linearBonusPercent != null
      ? percentInputValue(cfg.award.linearBonusPercent) : "",
    schedules
  };
}
function commissionDraftEqualsSaved(draft, cfg) {
  if (!draft) return true;
  const near = (a, b) => a === b
    || (a != null && b != null && Number.isFinite(a) && Number.isFinite(b)
      && Math.abs(a - b) < 0.0000001);
  const money = (v) => v && String(v).trim() ? parseMoney(v) : null;
  const award = (cfg && cfg.award) || {};
  if (draft.base !== (cfg && cfg.base === "liquida" ? "liquida" : "total")) return false;
  if (draft.periodicity !== (cfg && cfg.periodicity === "semanal" ? "semanal" : "mensal")) return false;
  if (!near(parsePercent(draft.tax), taxPercentOf(cfg))) return false;
  if (!near(money(draft.awardMin), award.minSold != null ? award.minSold : null)) return false;
  if (!near(money(draft.awardWage), award.minimumWage != null ? award.minimumWage : null)) return false;
  if (!near(parsePercent(draft.awardPercent), award.awardPercent != null ? award.awardPercent : null)) return false;
  if (!near(parsePercent(draft.awardLinear), award.linearBonusPercent != null ? award.linearBonusPercent : null)) return false;
  for (const code of [1, 2, 3, 4, 5, 6, 7]) {
    const typed = parseSchedule(draft.schedules[code]);
    const saved = ((cfg && cfg.schedules) || {})[code] || [];
    if (typed.length !== saved.length) return false;
    for (let i = 0; i < typed.length; i++)
      if (!near(typed[i], saved[i])) return false;
  }
  return true;
}
function commissionDraftValuesEqual(a, b) {
  if (!a || !b) return a === b;
  for (const key of ["base", "periodicity", "tax", "awardMin", "awardWage", "awardPercent", "awardLinear"])
    if (String(a[key] || "") !== String(b[key] || "")) return false;
  for (const code of [1, 2, 3, 4, 5, 6, 7])
    if (String(a.schedules[code] || "") !== String(b.schedules[code] || "")) return false;
  return true;
}
function readCommissionCard(card) {
  const value = (selector) => {
    const el = $(selector, card);
    return el ? el.value : "";
  };
  const schedules = {};
  $$("[data-rate-code]", card).forEach((input) => {
    schedules[input.dataset.rateCode] = input.value;
  });
  for (const code of [1, 2, 3, 4, 5, 6, 7])
    if (schedules[code] == null) schedules[code] = "";
  return {
    base: value("[data-commission-base]") || "total",
    periodicity: value("[data-commission-periodicity]") || "mensal",
    tax: value("[data-tax-percent]"),
    awardMin: value("[data-award-min]"),
    awardWage: value("[data-award-wage]"),
    awardPercent: value("[data-award-percent]"),
    awardLinear: value("[data-award-linear]"),
    schedules
  };
}
const commissionDraftBadgeHtml = (admId) => commissionDrafts.has(admId)
  ? `<span class="badge badge-warn" data-commission-draft-badge title="Alterações guardadas só nesta tela até salvar ou descartar. Somem se fechar ou recarregar a página.">● Não salvo</span>` : "";
const commissionDraftDiscardHtml = (admId) => commissionDrafts.has(admId)
  ? `<button type="button" class="btn btn-ghost btn-sm" data-action="commission-draft-discard" data-id="${esc(admId)}">Descartar alterações</button>` : "";
function syncCommissionDraftUi(card, admId) {
  const badgeSlot = $("[data-commission-draft-badge-slot]", card);
  if (badgeSlot) badgeSlot.innerHTML = commissionDraftBadgeHtml(admId);
  const discardSlot = $("[data-commission-draft-discard-slot]", card);
  if (discardSlot) discardSlot.innerHTML = commissionDraftDiscardHtml(admId);
}
/* Captura TODOS os campos editáveis do cartão a cada digitação,
   sem redesenhar (não rouba o foco de quem digita). Voltar os
   valores ao original apaga o rascunho e o selo some. */
function captureCommissionDraft(card) {
  if (!card || !isGestor()) return;
  const admId = card.dataset.commissionAdm;
  if (!admId) return;
  const draft = readCommissionCard(card);
  const cfg = ((D() && D().commissionSettings) || {})[admId]
    || { base: "total", schedules: {} };
  if (commissionDraftEqualsSaved(draft, cfg)) commissionDrafts.delete(admId);
  else commissionDrafts.set(admId, draft);
  syncCommissionDraftUi(card, admId);
}
function pruneCommissionDrafts() {
  if (!S.data || !Array.isArray(S.data.administradoras)) return;
  const ids = new Set(S.data.administradoras.map((a) => a.id));
  for (const id of [...commissionDrafts.keys()])
    if (!ids.has(id)) commissionDrafts.delete(id);
}
/* Confirmação ao sair da grade (trocar de aba ou de mês) com
   rascunho não salvo. O rascunho sobrevive na memória da tela,
   mas some se fechar/recarregar a página — isso fica claro. */
function confirmCommissionDraftLeave(onProceed) {
  pruneCommissionDrafts();
  const proceed = () => {
    try {
      const result = onProceed();
      if (result && result.catch) result.catch((e) => {
        toast(userErrorMessage(e), true);
        if (e && e.status === 401) { endLocalSession(); }
      });
    } catch (e) {
      toast(userErrorMessage(e), true);
    }
  };
  if (!commissionDrafts.size) { proceed(); return; }
  const names = [...commissionDrafts.keys()]
    .map((id) => { const adm = admById(id); return adm ? adm.name : "administradora"; })
    .join(", ");
  const root = openModal("Grade de comissão não salva", "",
    `<p style="line-height:1.55;margin:0">Você tem alterações <strong>não salvas</strong> na grade de <strong>${esc(names)}</strong>.</p>
    <p style="line-height:1.55">O rascunho fica <strong>guardado na memória desta tela</strong> enquanto você navega pelo CRM, até salvar ou descartar — ao voltar para Comissões, ele continua lá com o selo “Não salvo”. Mas ele <strong>some se fechar ou recarregar a página</strong>: para valer de verdade, salve a grade.</p>
    <div class="modal-actions">
      <button type="button" class="btn btn-ghost" data-draft-stay>Continuar editando</button>
      <button type="button" class="btn btn-danger" data-draft-discard-leave>Descartar e sair</button>
      <button type="button" class="btn btn-gold" data-draft-keep-leave>Sair mantendo o rascunho</button>
    </div>`);
  $("[data-draft-stay]", root).addEventListener("click", () => closeModal());
  $("[data-draft-keep-leave]", root).addEventListener("click", () => {
    closeModal();
    proceed();
  });
  $("[data-draft-discard-leave]", root).addEventListener("click", () => {
    commissionDrafts.clear();
    closeModal();
    proceed();
  });
}
function commissionConfigHtml() {
  const settings = D().commissionSettings || {};
  const adms = D().administradoras || [];
  if (!adms.length) return "";
  pruneCommissionDrafts();
  return `<h2 class="section-title" id="comissoes-percentuais" style="scroll-margin-top:16px">Grade de comissão por administradora e código <span class="badge badge-ok">Grade única · todos os segmentos</span></h2>
  <p class="muted" style="margin:-4px 2px 14px">${isGestor()
    ? "<strong>Sua comissão, do seu jeito:</strong> uma grade só por administradora, válida para <strong>imóvel, autos, pesados e demais segmentos</strong> — sem grade separada por segmento. Cada código 1–7 é um cronograma de parcelas de recebimento <strong>totalmente editável</strong>: digite os percentuais separados por ponto e vírgula (ex.: <strong>3,00; 0,10; 0,20</strong>) e o <strong>total do código recalcula na hora</strong>. Nada travado: a <strong>Promove</strong> já vem com a grade do representante (<strong>4,50% sobre a carta total contratada</strong>, código 1 pingando por mais parcelas e código 7 antecipando quase tudo, pagamento <strong>semanal</strong>), mas é só o ponto de partida — outro representante cadastra a comissão dele, <strong>3%, 5%</strong> ou o que for. Outras administradoras começam em branco, com grade e periodicidade próprias. Premiação do vendedor também é editável: na Promove, batendo <strong>R$ 350.000,00 ou mais vendido no mês</strong> o vendedor ganha <strong>0,6% sobre o total vendido no mês</strong>, independente de quanto passar da meta (<strong>R$ 350.000,00 × 0,6% = R$ 2.100,00</strong>; vendendo R$ 500.000,00, ganha R$ 3.000,00) — esse total já inclui o salário mínimo, e a premiação é a diferença (<strong>R$ 2.100,00 − R$ 1.621,00 = R$ 479,00</strong>), sem somar o total com o salário de novo. Abaixo da meta mensal, só o salário mínimo editável (hoje R$ 1.621,00). O percentual de premiação é editável. Salvar recalcula as parcelas <strong>previstas</strong>; recebidas e pagas não mudam. A administradora paga a comissão <strong>menos o imposto do CNPJ (padrão 6%, editável por administradora; 0 desliga)</strong>: borderô, comissões e simulação mostram <strong>bruta, desconto de imposto e líquida a receber</strong>, sem alterar a premiação do vendedor."
    : "Grade única cadastrada pelo gestor, válida para todos os segmentos. Em branco = ainda sem grade para aquele código."}</p>
  <div class="grid grid-2">${adms.map((adm) => {
    const cfg = settings[adm.id] || { base: "total", rates: {}, schedules: {} };
    const schedules = cfg.schedules || {};
    const configured = [1, 2, 3, 4, 5, 6, 7].filter((code) =>
      (schedules[code] || []).length).length;
    /* Rascunho digitado manda na tela; salvo só volta ao descartar.
       Se o rascunho voltou ao original, ele some junto com o selo. */
    let draft = commissionDrafts.get(adm.id) || null;
    if (draft && commissionDraftEqualsSaved(draft, cfg)) {
      commissionDrafts.delete(adm.id);
      draft = null;
    }
    const values = draft || commissionSavedValues(cfg);
    return `<section class="card commission-config" data-commission-adm="${esc(adm.id)}">
      <div class="record-head"><div class="who"><strong>${esc(adm.name)}</strong>
        <small>Grade única · imóvel, autos, pesados e demais · ${configured ? plural(configured, "código cadastrado", "códigos cadastrados") : "nenhuma grade cadastrada ainda"}</small></div>
        ${configured ? `<span class="badge badge-ok">Grade ativa</span>` : `<span class="badge badge-warn">⚠ Cadastrar grade</span>`}
        <span data-commission-draft-badge-slot>${commissionDraftBadgeHtml(adm.id)}</span></div>
      <div class="field" style="margin-top:14px"><label for="com-base-${esc(adm.id)}">Base de cálculo</label>
        <select id="com-base-${esc(adm.id)}" data-commission-base ${isGestor() ? "" : "disabled"}>
          <option value="total" ${values.base !== "liquida" ? "selected" : ""}>Carta total / contratada</option>
          <option value="liquida" ${values.base === "liquida" ? "selected" : ""}>Carta líquida (cliente pega)</option>
        </select></div>
      <div class="field" style="margin-top:10px"><label for="com-periodicity-${esc(adm.id)}">Periodicidade do pagamento</label>
        <select id="com-periodicity-${esc(adm.id)}" data-commission-periodicity>
          <option value="semanal" ${values.periodicity === "semanal" ? "selected" : ""}>Semanal</option>
          <option value="mensal" ${values.periodicity !== "semanal" ? "selected" : ""}>Mensal</option>
        </select></div>
      <div class="form-grid" style="margin-top:10px">
        <div class="field"><label for="com-tax-${esc(adm.id)}">Imposto do CNPJ descontado da comissão (%)</label>
          <input id="com-tax-${esc(adm.id)}" data-tax-percent inputmode="decimal" placeholder="6"
            value="${esc(values.tax)}">
          <p class="hint" style="margin:6px 0 0">A administradora paga a comissão <strong>menos esse imposto</strong> (padrão <strong>6%</strong>). Borderô e simulação mostram bruta, desconto e <strong>líquida a receber</strong>. Apagar repõe 6%; <strong>0</strong> desliga o desconto. Não altera a premiação do vendedor.</p></div>
        <div class="field"><label for="com-award-min-${esc(adm.id)}">Meta mínima mensal p/ premiação (vendido no mês)</label>
          <input id="com-award-min-${esc(adm.id)}" data-award-min data-mask="money" inputmode="decimal" placeholder="—"
            value="${esc(values.awardMin)}"></div>
        <div class="field"><label for="com-award-wage-${esc(adm.id)}">Salário mínimo se não bater a meta</label>
          <input id="com-award-wage-${esc(adm.id)}" data-award-wage data-mask="money" inputmode="decimal" placeholder="—"
            value="${esc(values.awardWage)}"></div>
        <div class="field"><label for="com-award-percent-${esc(adm.id)}">Premiação ao bater a meta (% sobre o vendido no mês)</label>
          <input id="com-award-percent-${esc(adm.id)}" data-award-percent inputmode="decimal" placeholder="0,6"
            value="${esc(values.awardPercent)}">
          <p class="hint" style="margin:6px 0 0">Batendo a meta, ganha esse percentual sobre <strong>todo o vendido no mês</strong> (ex.: 0,6% de R$ 350.000,00 = R$ 2.100,00 no total). O total já inclui o salário mínimo: premiação é a diferença, sem somar o total com o salário de novo.</p></div>
        <div class="field"><label for="com-award-linear-${esc(adm.id)}">Gratificação linear (%) — sobre vendido nas lineares</label>
          <input id="com-award-linear-${esc(adm.id)}" data-award-linear inputmode="decimal" placeholder="0,1"
            value="${esc(values.awardLinear)}"></div>
      </div>
      <h4 class="commission-group-title">Grade única — códigos 1 a 7 <small class="muted">(percentuais por parcela, editáveis; total recalcula ao digitar)</small></h4>
      <div class="commission-rates" role="group" aria-label="Grade única de comissão de ${esc(adm.name)}, códigos 1 a 7, válida para todos os segmentos">
        ${[1, 2, 3, 4, 5, 6, 7].map((code) => {
          const rawSchedule = values.schedules[code] || "";
          const list = parseSchedule(rawSchedule);
          const scheduleInvalid = list.some((v) => Number.isNaN(v) || v < 0 || v > 100)
            || scheduleSum(list) > 100 || list.length > 36;
          return `<div class="field commission-rate">
          <label for="com-rate-${esc(adm.id)}-${code}">Código ${code} <span class="commission-rate-total" data-schedule-total aria-live="polite">${scheduleInvalid ? "⚠ conferir" : list.length ? fmtPercent(scheduleSum(list)) : "—"}</span></label>
          <input id="com-rate-${esc(adm.id)}-${code}" data-rate-code="${code}" inputmode="decimal"${scheduleInvalid ? ' class="input-invalid"' : ""}
            value="${esc(rawSchedule)}" placeholder="Ex.: 3,00; 0,10; 0,20"
            ${isGestor() ? "" : "disabled"} aria-label="Cronograma do Código ${code} de ${esc(adm.name)} (grade única, todos os segmentos)">
          <small class="commission-rate-hint" data-schedule-hint>${scheduleInvalid ? "Percentuais separados por ponto e vírgula, somando até 100%" : list.length ? `${plural(list.length, "parcela", "parcelas")} · 1ª de ${fmtPercent(list[0])}` : "Em branco = sem grade neste código"}</small>
        </div>`;
        }).join("")}
      </div>
      ${isGestor() ? `<div class="record-actions"><span data-commission-draft-discard-slot>${commissionDraftDiscardHtml(adm.id)}</span><span class="spacer"></span>
        <button class="btn btn-gold btn-sm" data-action="commission-settings-save" data-id="${esc(adm.id)}">Salvar grade</button></div>` : ""}
    </section>`;
  }).join("")}</div>`;
}
function commissionInstallmentsHtml(c) {
  const list = c.installments || [];
  if (!list.length) return "";
  const received = list.filter((i) => i.status === "recebida" || i.status === "paga").length;
  return `<div class="commission-installments">
    <p class="small muted" style="margin:11px 0 6px"><strong>Parcelas de recebimento</strong> · ${received} de ${list.length} recebida(s) · ${esc(SEGMENTS[c.segment] || c.segment || "")}</p>
    ${list.map((inst) => {
      const [label, cls] = INSTALLMENT_STATUS[inst.status] || [inst.status, "badge-gray"];
      return `<div class="installment-row">
        <div class="who"><strong>${inst.n}ª parcela · ${fmtPercent(inst.percent)} · bruta ${fmtMoney(grossOf(inst))} · líquida ${fmtMoney(netOf(inst))}</strong>
          <small>Imposto do CNPJ ${fmtPercent(taxPercentOf(inst.taxPercent != null ? inst : c))}: −${fmtMoney(taxOf(inst))} · Prevista para ${esc(dueDateLabel(inst, c.periodicity))}${inst.anticipated ? ` · antecipada de ${esc(inst.originalDueDate ? weekLabel(inst.originalDueDate) : monthLabel(inst.originalDueMonth))}${inst.anticipationReason ? ": " + esc(inst.anticipationReason) : ""}` : ""}${inst.receivedAt ? " · recebida em " + fmtDate(inst.receivedAt) : ""}${inst.paidAt ? " · paga em " + fmtDate(inst.paidAt) : ""}</small></div>
        <span class="badge ${cls}">${esc(label)}</span>
        ${isGestor() && c.status !== "cancelada" ? `<span class="installment-actions">
          ${inst.status === "prevista" ? `<button class="btn btn-royal btn-sm" data-action="commission-receive" data-id="${esc(c.id)}" data-installment="${inst.n}">Marcar recebida</button>` : ""}
          ${inst.status === "prevista" && isGestor() ? `<button class="btn btn-ghost btn-sm" data-action="commission-anticipate" data-id="${esc(c.id)}" data-installment="${inst.n}">Antecipar</button>` : ""}
          ${inst.status === "recebida" ? `<button class="btn btn-gold btn-sm" data-action="commission-pay" data-id="${esc(c.id)}" data-installment="${inst.n}">Marcar paga ao vendedor</button>` : ""}
          ${isGestor() && (inst.status === "recebida" || inst.status === "paga") ? `<button class="btn btn-ghost btn-sm" data-action="commission-undo" data-id="${esc(c.id)}" data-installment="${inst.n}">Desfazer marcação</button>` : ""}
        </span>` : ""}
      </div>`;
    }).join("")}
  </div>`;
}
function commissionCardHtml(c) {
  const lead = leadById(c.leadId);
  const team = commissionTeamId(c) ? teamById(commissionTeamId(c)) : null;
  const [statusLabel, statusCls] = COMMISSION_STATUS[c.status] || [c.status, "badge-gray"];
  const noValue = c.amount == null && c.status !== "cancelada";
  return `<article class="record">
    <div class="record-head"><div class="who"><strong>${esc((lead && lead.name) || c.clientName || "Cliente")}</strong>
      <small>Vendedor: ${esc(sellerName(c.sellerId))}${team ? " · " + esc(team.name) : ""} · Venda de ${fmtDate(c.saleDate)}</small></div>
      <span class="money-big" title="Comissão líquida a receber (bruta menos imposto do CNPJ)">${c.amount == null ? "Sem valor" : fmtMoney(netOf(c))}</span></div>
    ${c.amount == null ? "" : `<p class="small muted" style="margin:2px 0 0">Líquida a receber · bruta ${fmtMoney(grossOf(c))} − imposto do CNPJ ${fmtPercent(taxPercentOf(c))} (${fmtMoney(taxOf(c))})</p>`}
    <div class="record-meta">
      <span class="badge ${statusCls}">${esc(statusLabel)}</span>
      <span class="badge badge-dark">${esc(c.administradoraName || (admById(c.administradoraId) || {}).name || "Administradora")} · Grupo ${esc(c.group || "—")} · Cota ${esc(c.quota || "—")}${c.code ? " · " + esc(saleCodeLabel(c.code)) : ""} · ${esc(SEGMENTS[c.segment] || c.segment || "")}</span>
      ${!c.code ? `<span class="badge badge-warn">⚠ Venda sem código</span>` : ""}
      ${noValue && c.code ? `<span class="badge badge-warn">⚠ Sem grade cadastrada</span>` : ""}
    </div>
    <dl class="kv">
      <div><dt>Carta total</dt><dd>${fmtMoney(c.cardTotal)}</dd></div>
      <div><dt>Carta líquida</dt><dd>${c.cardNet == null ? "—" : fmtMoney(c.cardNet)}</dd></div>
      <div><dt>Base de cálculo</dt><dd>${esc(COMMISSION_BASE_LABEL[c.baseType] || "Carta total")}${c.baseValue == null ? "" : " · " + fmtMoney(c.baseValue)}</dd></div>
      <div><dt>Percentual total</dt><dd>${c.percent == null ? "—" : fmtPercent(c.percent)}</dd></div>
      <div><dt>Comissão bruta</dt><dd>${c.amount == null ? "—" : fmtMoney(grossOf(c))}</dd></div>
      <div><dt>Imposto do CNPJ</dt><dd>${c.amount == null ? "—" : fmtPercent(taxPercentOf(c)) + " · −" + fmtMoney(taxOf(c))}</dd></div>
      <div><dt>Líquida a receber</dt><dd>${c.amount == null ? "—" : fmtMoney(netOf(c))}</dd></div>
      ${isGestor() ? `<div><dt>Valor do vendedor</dt><dd>${commissionSellerAmount(c) == null ? "—" : fmtMoney(commissionSellerAmount(c))} <small class="muted">(repasse ${fmtPercent(c.sellerPercent != null ? c.sellerPercent : sellerShareOf(c.sellerId))})</small></dd></div>` : ""}
      ${c.receivedAt ? `<div><dt>Primeiro recebimento</dt><dd>${fmtDate(c.receivedAt)}</dd></div>` : ""}
      ${c.paidAt ? `<div><dt>Paga ao vendedor em</dt><dd>${fmtDate(c.paidAt)}</dd></div>` : ""}
    </dl>
    ${commissionInstallmentsHtml(c)}
    ${c.status === "cancelada" && c.cancelReason
      ? `<div class="missing-box" style="margin-top:13px"><strong>Comissão cancelada:</strong> ${esc(c.cancelReason)}</div>` : ""}
    ${isGestor() && (c.isAdjustment || c.manualAmount) && c.adjustmentReason
      ? `<p class="small muted" style="margin:11px 0 0"><strong>${c.isAdjustment ? "Lançamento de diferença" : "Valor ajustado pelo gestor"}:</strong> ${esc(c.adjustmentReason)}</p>` : ""}
    ${noValue ? `<p class="small muted" style="margin:11px 0 0">${c.code
      ? (isGestor() ? "Cadastre a grade deste código acima e as parcelas aparecem aqui." : "O gestor ainda não cadastrou a grade deste código.")
      : "A venda foi aprovada sem código. Edite a venda, informe o código e aprove de novo para calcular."}</p>` : ""}
    ${isGestor() && c.status !== "cancelada" ? `<div class="record-actions"><span class="spacer"></span>
      <button class="btn btn-ghost btn-sm" data-action="commission-adjust" data-id="${esc(c.id)}">Ajustar valor</button>
    </div>` : ""}
  </article>`;
}
function commissionMarkModal(commission, kind, installmentN) {
  const isPay = kind === "pay";
  const inst = installmentN
    ? (commission.installments || []).find((i) => i.n === Number(installmentN)) : null;
  const amount = inst ? inst.amount : commission.amount;
  const netAmount = inst ? netOf(inst) : netOf(commission);
  const taxAmount = inst ? taxOf(inst) : taxOf(commission);
  const root = openModal(isPay ? "Marcar parcela como paga" : "Marcar parcela como recebida",
    isPay
      ? `Pagar ${inst ? `a ${inst.n}ª parcela de ` : ""}${amount == null ? "a comissão" : fmtMoney(amount)} para ${sellerName(commission.sellerId)}.`
      : `${inst ? `${inst.n}ª parcela de ` : "Comissão de "}${sellerName(commission.sellerId)}${amount == null ? "" : ` bruta de ${fmtMoney(amount)}, menos imposto do CNPJ de ${fmtMoney(taxAmount)}, líquida de ${fmtMoney(netAmount)}`} recebida da administradora.`,
    `<form id="commission-mark-form" novalidate><div class="form-grid">
      ${field(isPay ? "Data do pagamento" : "Data do recebimento", dateIn("com-mark-date", todaySP()),
        { id: "com-mark-date", required: true, full: true, help: "Pode ser uma data passada, se o dinheiro entrou antes." })}
    </div><div id="form-error" style="margin-top:16px"></div>
    <div class="modal-actions"><button type="button" class="btn btn-ghost" data-cancel>Cancelar</button>
    <button type="submit" class="btn btn-gold">${isPay ? "Confirmar pagamento" : "Confirmar recebimento"}</button></div></form>`);
  $("[data-cancel]", root).addEventListener("click", requestCloseModal);
  wireForm("commission-mark-form", (form) => ({
      date: val(form, "com-mark-date"),
      ...(inst ? { installment: inst.n } : {})
    }),
    (data) => post(`/api/commissions/${commission.id}/${kind}`, data),
    isPay ? "Parcela marcada como paga ao vendedor." : "Parcela marcada como recebida.");
}
function commissionAnticipateModal(commission, installmentN) {
  const inst = (commission.installments || []).find((i) => i.n === Number(installmentN));
  if (!inst) return;
  const root = openModal("Antecipar parcela de comissão",
    `${inst.n}ª parcela bruta de ${fmtMoney(grossOf(inst))}, líquida de ${fmtMoney(netOf(inst))} após imposto do CNPJ de ${fmtMoney(taxOf(inst))} (${fmtPercent(inst.percent)}), prevista para ${dueDateLabel(inst, commission.periodicity)}. Antecipar muda a data/semana prevista no borderô — ex.: parcela embutida no cliente.`,
    `<form id="commission-anticipate-form" novalidate><div class="form-grid">
      ${field("Antecipar para a data", `<input id="ant-date" name="ant-date" type="date" value="${esc(todaySP())}">`,
        { id: "ant-date", required: true, help: "Data em que a parcela passa a ser prevista no borderô (a semana dela)." })}
      ${field("Motivo da antecipação", `<textarea id="ant-reason" name="ant-reason" rows="3" placeholder="Ex.: parcela embutida no cliente"></textarea>`,
        { id: "ant-reason", required: true, full: true })}
    </div><div id="form-error" style="margin-top:16px"></div>
    <div class="modal-actions"><button type="button" class="btn btn-ghost" data-cancel>Cancelar</button>
    <button type="submit" class="btn btn-gold">Antecipar parcela</button></div></form>`);
  $("[data-cancel]", root).addEventListener("click", requestCloseModal);
  wireForm("commission-anticipate-form", (form) => ({
      date: val(form, "ant-date"), reason: val(form, "ant-reason")
    }),
    async (data) => {
      if (!data.reason) throw new Error("Informe o motivo da antecipação.");
      const r = await post(`/api/commissions/${commission.id}/installments/${inst.n}/anticipate`, data);
      invalidateBordero();
      return r;
    },
    "Parcela antecipada com motivo registrado.");
}
/* ============================================================
   SIMULAÇÃO de comissão e premiação — SÓ DO GESTOR, para testar
   sem gravar venda (a venda de teste não gera comissão). Conta
   pura no navegador, espelhando o servidor: grade única por
   código, parcelas pela periodicidade, premiação é o percentual
   sobre o vendido no mês ao bater a meta (total = salário +
   diferença), gratificação linear só batendo
   a meta mensal da Promove. Nada persiste: sem chamada de API.
   ============================================================ */
/* SIM-CALC-START */
function commissionSimulationCalc(input) {
  const round2 = (v) => Math.round((Number(v) || 0) * 100) / 100;
  /* Igual ao servidor: zero interno mantém parcela/data (não
     filtra); só zeros finais são cortados. Tudo zero = sem grade. */
  const schedule = (input.schedule || []).map((v) => Number(v) || 0);
  while (schedule.length && schedule[schedule.length - 1] === 0) schedule.pop();
  const percent = schedule.length
    ? Math.round(schedule.reduce((t, v) => t + Number(v), 0) * 10000) / 10000 : null;
  const baseValue = round2(input.baseValue);
  const amount = percent !== null ? round2(baseValue * percent / 100) : null;
  const dueDate = (idx) => {
    const base = /^\d{4}-\d{2}-\d{2}$/.test(input.date || "") ? input.date : "2026-01-01";
    if (input.periodicity === "semanal") {
      const d = new Date(base + "T12:00:00Z");
      d.setUTCDate(d.getUTCDate() + idx * 7);
      return d.toISOString().slice(0, 10);
    }
    const [y, m, day] = base.split("-").map(Number);
    const target = new Date(Date.UTC(y, m - 1 + idx, 1));
    const last = new Date(Date.UTC(target.getUTCFullYear(), target.getUTCMonth() + 1, 0)).getUTCDate();
    target.setUTCDate(Math.min(day, last));
    return target.toISOString().slice(0, 10);
  };
  const taxPercent = input.taxPercent != null && Number.isFinite(Number(input.taxPercent))
    && Number(input.taxPercent) >= 0 && Number(input.taxPercent) <= 100
    ? Number(input.taxPercent) : 6;
  const taxAmount = amount === null ? null : round2(amount * taxPercent / 100);
  const netAmount = amount === null ? null : round2(amount - taxAmount);
  const installments = amount === null ? [] : schedule.map((p, idx) => {
    const gross = round2(baseValue * p / 100);
    const tax = round2(gross * taxPercent / 100);
    return {
      n: idx + 1, percent: p, amount: gross, grossAmount: gross,
      taxPercent, taxAmount: tax, netAmount: round2(gross - tax),
      dueDate: dueDate(idx)
    };
  });
  if (installments.length) {
    const diff = round2(amount - installments.reduce((t, i) => t + i.amount, 0));
    const last = installments[installments.length - 1];
    last.amount = round2(last.amount + diff);
    last.grossAmount = last.amount;
    for (const inst of installments) {
      inst.taxAmount = round2(inst.amount * taxPercent / 100);
      inst.netAmount = round2(inst.amount - inst.taxAmount);
    }
    const taxDiff = round2(taxAmount
      - installments.reduce((t, i) => t + i.taxAmount, 0));
    last.taxAmount = round2(last.taxAmount + taxDiff);
    last.netAmount = round2(last.amount - last.taxAmount);
  }
  const award = input.award || {};
  const soldMonth = round2(input.soldMonth);
  const minSold = award.minSold != null ? Number(award.minSold) : null;
  const wage = award.minimumWage != null ? Number(award.minimumWage) : null;
  const hitGoal = minSold !== null && soldMonth >= minSold;
  const awardPercent = award.awardPercent != null ? Number(award.awardPercent) : null;
  const awardTotalAmount = hitGoal && awardPercent !== null
    ? round2(soldMonth * awardPercent / 100) : null;
  let salaryComponent = null, bonusAmount = null, remuneration = null;
  if (hitGoal && awardTotalAmount !== null) {
    bonusAmount = round2(Math.max(0, awardTotalAmount - (wage || 0)));
    remuneration = round2(Math.max(awardTotalAmount, wage || 0));
    salaryComponent = round2(remuneration - bonusAmount);
  } else if (!hitGoal && wage !== null) {
    salaryComponent = round2(wage); bonusAmount = 0; remuneration = round2(wage);
  }
  const linearPercent = award.linearBonusPercent != null
    ? Number(award.linearBonusPercent) : null;
  const soldLinear = round2(input.soldLinear);
  const linearAmount = hitGoal && linearPercent !== null
    ? round2(soldLinear * linearPercent / 100) : 0;
  return {
    percent, amount, grossAmount: amount, taxPercent, taxAmount, netAmount,
    baseValue, installments,
    soldMonth, minSold, hitGoal,
    missingToGoal: minSold === null ? null : round2(Math.max(0, minSold - soldMonth)),
    awardPercent, awardTotalAmount, salaryComponent, bonusAmount, remuneration,
    minimumWage: wage, linearPercent, soldLinear, linearAmount,
    folhaTotal: remuneration === null ? null : round2(remuneration + linearAmount)
  };
}
/* SIM-CALC-END */
function simDefaults() {
  const d = D();
  const sellers = d.sellers || [];
  const adms = d.administradoras || [];
  if (!sellers.some((s) => s.id === S.simSeller)) {
    const first = sellers.find((s) => s.active !== false) || sellers[0];
    S.simSeller = first ? first.id : "";
  }
  if (!adms.some((a) => a.id === S.simAdm)) {
    const principal = adms.find((a) => a.awardPrimary);
    S.simAdm = principal ? principal.id : (adms[0] ? adms[0].id : "");
  }
  return { sellers, adms };
}
function simResultHtml() {
  const d = D();
  const settings = d.commissionSettings || {};
  const adm = admById(S.simAdm);
  const cfg = (adm && settings[adm.id]) || { base: "total", periodicity: "mensal", schedules: {}, award: {} };
  const principalAdm = (d.administradoras || []).find((a) => a.awardPrimary) || adm;
  const awardCfg = ((principalAdm && settings[principalAdm.id]) || cfg).award || {};
  const seller = sellerById(S.simSeller);
  const calc = commissionSimulationCalc({
    schedule: (cfg.schedules || {})[S.simCode] || [],
    taxPercent: taxPercentOf(cfg),
    baseValue: S.simCard, periodicity: cfg.periodicity, date: S.simDate,
    award: awardCfg, soldMonth: S.simSoldMonth, soldLinear: S.simSoldLinear
  });
  const weekStart = weekStartMonday(S.simDate || todaySP());
  const weekEnd = addDaysStr(weekStart, 6);
  const borderoWeek = calc.installments
    .filter((i) => i.dueDate >= weekStart && i.dueDate <= weekEnd);
  const borderoWeekTotal = Math.round(borderoWeek.reduce((t, i) => t + i.amount, 0) * 100) / 100;
  const borderoWeekTax = Math.round(borderoWeek.reduce((t, i) => t + (i.taxAmount || 0), 0) * 100) / 100;
  const borderoWeekNet = Math.round(borderoWeek.reduce((t, i) => t + (i.netAmount || 0), 0) * 100) / 100;
  const folhaDue = shiftMonth(String(S.simDate || todaySP()).slice(0, 7), 1) + "-01";
  const noGrade = calc.amount === null;
  return `
  <div class="bordero-totals" aria-live="polite">
    <div><span>Comissão bruta · ${esc(saleCodeLabel(S.simCode))}</span>
      <strong>${noGrade ? "Sem grade" : fmtMoney(calc.grossAmount)}</strong></div>
    <div><span>Imposto do CNPJ · ${fmtPercent(calc.taxPercent)}</span>
      <strong>${noGrade ? "—" : "−" + fmtMoney(calc.taxAmount)}</strong></div>
    <div><span>Líquida a receber</span>
      <strong>${noGrade ? "—" : fmtMoney(calc.netAmount)}</strong></div>
    <div><span>Percentual da grade</span>
      <strong>${calc.percent === null ? "—" : fmtPercent(calc.percent)}</strong></div>
    <div><span>Borderô da semana · líquida</span><strong>${fmtMoney(borderoWeekNet)}</strong></div>
    <div><span>Folha do dia 1º · ${esc(seller ? seller.name : "vendedor")}</span>
      <strong>${calc.folhaTotal === null ? "—" : fmtMoney(calc.folhaTotal)}</strong></div>
  </div>
  ${noGrade ? `<p class="small muted">Sem grade cadastrada para o ${esc(saleCodeLabel(S.simCode))} de ${esc(adm ? adm.name : "administradora")} — cadastre na grade abaixo e a simulação calcula na hora.</p>` : `
  <p class="small muted" style="margin:0 0 6px"><strong>Parcelas de recebimento</strong> (${cfg.periodicity === "semanal" ? "semanais" : "mensais"}) · base ${esc(COMMISSION_BASE_LABEL[cfg.base] || "Carta total")} de ${fmtMoney(calc.baseValue)}${cfg.base === "liquida" ? " — nesta simulação o valor informado entra como base; informe a carta líquida para precisão" : ""} · ${esc(SEGMENTS[S.simSegment] || "")} · repasse de referência ${fmtPercent(sellerShareOf(S.simSeller))}</p>
  <div class="commission-installments">${calc.installments.map((inst) => `
    <div class="installment-row"><div class="who">
      <strong>${inst.n}ª parcela · ${fmtPercent(inst.percent)} · bruta ${fmtMoney(inst.grossAmount)} · líquida ${fmtMoney(inst.netAmount)}</strong>
      <small>Imposto do CNPJ ${fmtPercent(inst.taxPercent)}: −${fmtMoney(inst.taxAmount)} · Prevista para ${esc(cfg.periodicity === "semanal" ? weekLabel(inst.dueDate) : monthLabel(inst.dueDate.slice(0, 7)))} (${fmtDate(inst.dueDate)})</small></div>
      <span class="badge badge-warn">Prevista · simulação</span></div>`).join("")}
  </div>
  <p class="small muted" style="margin:8px 0 0"><strong>Borderô da semana</strong> (${esc(weekLabel(S.simDate))}): ${borderoWeek.length
    ? `${plural(borderoWeek.length, "parcela prevista", "parcelas previstas")}: bruta <strong>${fmtMoney(borderoWeekTotal)}</strong> − imposto do CNPJ <strong>${fmtMoney(borderoWeekTax)}</strong> = líquida <strong>${fmtMoney(borderoWeekNet)}</strong> para pagar o representante nesta semana.`
    : "nenhuma parcela prevista nesta semana."}</p>`}
  <div class="alert-amber" role="status" style="margin:12px 0 0"><div>
    <strong>Meta mensal da administradora principal: ${calc.minSold === null ? "sem meta cadastrada"
      : calc.hitGoal ? `batida — vendido ${fmtMoney(calc.soldMonth)} de ${fmtMoney(calc.minSold)}`
      : `faltam ${fmtMoney(calc.missingToGoal)} — vendido ${fmtMoney(calc.soldMonth)} de ${fmtMoney(calc.minSold)}`}</strong>
    <p>${calc.hitGoal && calc.awardTotalAmount !== null
      ? `${fmtPercent(calc.awardPercent || 0)} sobre ${fmtMoney(calc.soldMonth)} vendido no mês = ${fmtMoney(calc.awardTotalAmount)} no total = salário mínimo ${fmtMoney(calc.salaryComponent || 0)} + premiação ${fmtMoney(calc.bonusAmount || 0)} (diferença, sem somar o total com o salário de novo).`
      : calc.hitGoal
        ? "Meta batida, mas sem percentual de premiação cadastrado."
        : `Abaixo da meta: só o salário mínimo${calc.minimumWage === null ? " (cadastre o valor na grade)" : " de " + fmtMoney(calc.minimumWage)}.`}
    Gratificação linear: <strong>${fmtMoney(calc.linearAmount)}</strong>${calc.linearPercent === null ? ""
      : calc.hitGoal
        ? ` (${fmtPercent(calc.linearPercent)} sobre ${fmtMoney(calc.soldLinear)} vendido nas lineares sem adesão).`
        : ` — só entra batendo a meta mensal da administradora principal (vendido nas lineares: ${fmtMoney(calc.soldLinear)}).`}
    <strong>Folha do dia 1º (${fmtDate(folhaDue)}): ${calc.folhaTotal === null ? "—" : fmtMoney(calc.folhaTotal)}</strong> para ${esc(seller ? seller.name : "o vendedor")}.</p>
  </div></div>`;
}
function commissionSimulationHtml() {
  if (!isGestor()) return "";
  const { sellers, adms } = simDefaults();
  const moneyField = (id, label, value, help) => `
    <div class="field"><label for="${id}">${label}</label>
      <input id="${id}" data-sim-field="${id}" data-mask="money" inputmode="decimal"
        value="${esc(moneyInputValue(value))}" placeholder="0,00" autocomplete="off">
      ${help ? `<small class="hint">${help}</small>` : ""}</div>`;
  return `<section class="card bordero-card sim-card" aria-label="Simulação de comissão e premiação">
    <div class="record-head"><div class="who"><strong>Simulação de comissão e premiação</strong>
      <small>Teste a conta sem gravar venda — a venda de teste não gera comissão, aqui você vê comissão, borderô da semana, premiação e folha do dia 1º antes de vender.</small></div>
      <span class="badge sim-badge">SIMULAÇÃO</span></div>
    <p class="hint" style="margin-top:8px"><strong>Nada é gravado:</strong> nenhum cliente, venda, comissão ou pagamento nasce desta simulação. Só o gestor vê. Os valores recalculam ao digitar, pela grade e premiação cadastradas.</p>
    <div class="form-grid sim-form">
      <div class="field"><label for="sim-seller">Vendedor</label>
        <select id="sim-seller" data-sim-field="sim-seller">
          ${sellers.length ? sellers.map((s) => `<option value="${esc(s.id)}" ${s.id === S.simSeller ? "selected" : ""}>${esc(s.name)}</option>`).join("")
            : `<option value="">Cadastre um vendedor na Equipe</option>`}
        </select></div>
      <div class="field"><label for="sim-adm">Administradora</label>
        <select id="sim-adm" data-sim-field="sim-adm">
          ${adms.map((a) => `<option value="${esc(a.id)}" ${a.id === S.simAdm ? "selected" : ""}>${esc(a.name)}${a.linear ? " · linear (sem adesão)" : ""}</option>`).join("")}
        </select></div>
      <div class="field"><label for="sim-segment">Segmento</label>
        <select id="sim-segment" data-sim-field="sim-segment">${optionsHtml(SEGMENTS, S.simSegment, "")}</select></div>
      <div class="field"><label for="sim-code">Código</label>
        <select id="sim-code" data-sim-field="sim-code">
          ${[1, 2, 3, 4, 5, 6, 7].map((c) => `<option value="${c}" ${String(c) === String(S.simCode) ? "selected" : ""}>${esc(saleCodeLabel(c))}</option>`).join("")}
        </select></div>
      ${moneyField("sim-card", "Carta total / contratada", S.simCard, "")}
      <div class="field"><label for="sim-date">Data da venda simulada</label>
        <input id="sim-date" data-sim-field="sim-date" type="date" value="${esc(S.simDate)}"></div>
      ${moneyField("sim-sold-month", "Vendido no mês na administradora principal", S.simSoldMonth, "Total do mês do vendedor, já contando esta carta. Meta: R$ 350.000,00.")}
      ${moneyField("sim-sold-linear", "Vendido nas lineares no mês", S.simSoldLinear, "Administradoras sem adesão. Gratificação de 0,1% batendo a meta.")}
    </div>
    <div id="sim-result">${simResultHtml()}</div>
  </section>`;
}
function viewComissoes() {
  const d = D();
  const all = d.commissions || [];
  const scopeLabel = periodScopeLabel(S.comPeriod, S.comWeek);
  const inScope = all.filter((c) =>
    dateInPeriod(c.saleDate || (c.month ? c.month + "-01" : ""), S.comPeriod, S.comWeek)
    && (!S.comSeller || c.sellerId === S.comSeller)
    && (!S.comTeam || commissionTeamId(c) === S.comTeam)
    && (!S.comAdm || c.administradoraId === S.comAdm)
    && (!S.comCode || String(c.code || "") === S.comCode));
  const listed = inScope
    .filter((c) => !S.comStatus || c.status === S.comStatus)
    .slice()
    .sort((a, b) => {
      const rank = { a_receber: 0, recebida: 1, paga: 2, cancelada: 3 };
      return (rank[a.status] - rank[b.status])
        || String(b.saleDate || b.createdAt || "").localeCompare(String(a.saleDate || a.createdAt || ""));
    });
  const sum = (rows) => rows.reduce((total, c) => total + (Number(c.amount) || 0), 0);
  /* Cartões somam PARCELAS pela data prevista: semana (Promove),
     mês ou todos os períodos. */
  const periodInstallments = all
    .filter((c) => c.status !== "cancelada"
      && (!S.comSeller || c.sellerId === S.comSeller)
      && (!S.comTeam || commissionTeamId(c) === S.comTeam)
      && (!S.comAdm || c.administradoraId === S.comAdm)
      && (!S.comCode || String(c.code || "") === S.comCode))
    .flatMap((c) => (c.installments || []).map((inst) => ({ c, inst })))
    .filter(({ inst }) => inst.status !== "cancelada"
      && dateInPeriod(inst.dueDate || (inst.dueMonth ? inst.dueMonth + "-01" : ""), S.comPeriod, S.comWeek));
  const instSum = (status, key = "amount") => periodInstallments
    .filter(({ inst }) => inst.status === status)
    .reduce((total, { inst }) => total + (Number(
      key === "netAmount" ? netOf(inst) : key === "taxAmount" ? taxOf(inst) : inst.amount) || 0), 0);
  const instCount = (status) => periodInstallments
    .filter(({ inst }) => inst.status === status).length;
  /* Valor do vendedor por parcela: sellerAmount gravado; parcela
     antiga sem ele recalcula pelo repasse da comissão/vendedor. */
  const instSellerAmount = (c, inst) => inst.sellerAmount != null
    ? Number(inst.sellerAmount) || 0
    : Math.round((Number(inst.amount) || 0)
        * (c.sellerPercent != null ? Number(c.sellerPercent) : sellerShareOf(c.sellerId))) / 100;
  const instSellerSum = (status) => periodInstallments
    .filter(({ inst }) => inst.status === status)
    .reduce((total, { c, inst }) => total + instSellerAmount(c, inst), 0);
  const aReceber = inScope.filter((c) => c.status === "a_receber");
  const semValor = all.filter((c) => c.status !== "cancelada" && c.amount == null
    && dateInPeriod(c.saleDate || (c.month ? c.month + "-01" : ""), S.comPeriod, S.comWeek)).length;
  const settings = d.commissionSettings || {};
  const admSemPercentual = isGestor()
    ? (d.administradoras || []).filter((adm) => {
        const cfg = settings[adm.id];
        return !cfg || ![1, 2, 3, 4, 5, 6, 7].some((code) =>
          cfg.schedules && (cfg.schedules[code] || []).length);
      }) : [];
  const ranking = (() => {
    const map = new Map();
    for (const c of inScope) {
      if (c.status === "cancelada") continue;
      const row = map.get(c.sellerId) || { sellerId: c.sellerId, total: 0, count: 0, semValor: 0 };
      row.total += Number(c.amount) || 0;
      row.netTotal = (row.netTotal || 0) + (Number(netOf(c)) || 0);
      row.taxTotal = (row.taxTotal || 0) + (Number(taxOf(c)) || 0);
      row.count += 1;
      if (c.amount == null) row.semValor += 1;
      map.set(c.sellerId, row);
    }
    return [...map.values()].sort((a, b) => b.total - a.total || b.count - a.count).slice(0, 10);
  })();
  const rankingMax = Math.max(1, ...ranking.map((r) => r.total));
  const hasFilters = S.comSeller || S.comTeam || S.comAdm || S.comCode || S.comStatus || S.comPeriod !== "semana";
  return `
  <h2 class="section-title" style="margin-top:2px">Comissões da equipe <span class="badge badge-royal">${esc(scopeLabel)}</span></h2>
  <p class="muted" style="margin:0 2px 16px">A comissão nasce quando o <strong>administrativo aprova a venda</strong>, pela grade única da administradora e do código (vale para todos os segmentos), com as parcelas de recebimento previstas conforme a periodicidade. Na Promove, paga <strong>semanalmente</strong> e são <strong>4,50% sobre a carta total contratada</strong>. A administradora paga <strong>menos o imposto do CNPJ (padrão 6%, editável)</strong>: os cartões abaixo destacam a <strong>líquida a receber</strong>, com a bruta e o desconto ao lado. Venda devolvida cancela a comissão com o motivo. Venda de teste não gera comissão.</p>
  ${admSemPercentual.length ? `<div class="alert-amber" role="alert">${icon("alerta")}
    <div><strong>Falta cadastrar a grade de ${esc(admSemPercentual.map((a) => a.name).join(", "))}</strong>
    <p>Sem grade, a comissão nasce sem valor. Cadastre a grade única por código logo abaixo.</p>
    ${isGestor() ? `<button class="btn btn-gold btn-sm" style="margin-top:10px" data-action="commission-goto-rates">Cadastrar grade</button>` : ""}</div></div>` : ""}
  <div class="grid grid-4 indicators-grid" aria-label="Resumo de comissões de ${esc(scopeLabel)}">
    <div class="kpi indicator-kpi"><div class="kpi-label">${icon("relogio")} Líquida a receber no período</div>
      <div class="kpi-value indicator-money">${fmtMoney(instSum("prevista", "netAmount"))}</div>
      <div class="kpi-sub">bruta ${fmtMoney(instSum("prevista"))} − imposto ${fmtMoney(instSum("prevista", "taxAmount"))} · ${plural(instCount("prevista"), "parcela prevista", "parcelas previstas")}${semValor ? ` · ${plural(semValor, "comissão sem valor", "comissões sem valor")} (grade a cadastrar)` : ""}</div></div>
    <div class="kpi indicator-kpi"><div class="kpi-label">${icon("check")} Líquidas recebidas no período</div>
      <div class="kpi-value indicator-money">${fmtMoney(instSum("recebida", "netAmount") + instSum("paga", "netAmount"))}</div>
      <div class="kpi-sub">bruta ${fmtMoney(instSum("recebida") + instSum("paga"))} − imposto ${fmtMoney(instSum("recebida", "taxAmount") + instSum("paga", "taxAmount"))} · ${plural(instCount("recebida") + instCount("paga"), "parcela recebida", "parcelas recebidas")} da administradora</div></div>
    <div class="kpi indicator-kpi"><div class="kpi-label">${icon("vendas")} A pagar aos vendedores</div>
      <div class="kpi-value indicator-money">${fmtMoney(instSellerSum("recebida"))}</div>
      <div class="kpi-sub">valor dos vendedores (sellerAmount) · referência bruta recebida ${fmtMoney(instSum("recebida"))} · líquida em caixa ${fmtMoney(instSum("recebida", "netAmount"))} · ${plural(instCount("recebida"), "parcela aguardando pagamento", "parcelas aguardando pagamento")}</div></div>
    <div class="kpi indicator-kpi"><div class="kpi-label">${icon("meta")} Pagas no período</div>
      <div class="kpi-value indicator-money">${fmtMoney(instSum("paga"))}</div>
      <div class="kpi-sub">bruta · líquida recebida ${fmtMoney(instSum("paga", "netAmount"))} · ${plural(instCount("paga"), "parcela paga", "parcelas pagas")} ao vendedor</div></div>
  </div>
  ${commissionSimulationHtml()}
  ${commissionConfigHtml()}
  <h2 class="section-title">Comissões por venda <span class="badge badge-royal">${fmtNum(listed.length)}</span></h2>
  <div class="toolbar commission-filters" aria-label="Filtros de comissões">
    <select class="select-pill" id="com-period-scope" aria-label="Filtrar por período">
      <option value="semana" ${S.comPeriod === "semana" ? "selected" : ""}>Semana</option>
      <option value="mes" ${S.comPeriod === "mes" ? "selected" : ""}>${esc(monthLabel(S.month))}</option>
      <option value="todos" ${S.comPeriod === "todos" ? "selected" : ""}>Todos os períodos</option>
    </select>
    ${S.comPeriod === "semana" ? `<input class="select-pill" type="date" id="com-week" value="${esc(S.comWeek)}" aria-label="Semana das comissões">` : ""}
    ${d.sellers.length ? `<select class="select-pill" id="com-seller" aria-label="Filtrar por vendedor">${sellerOptions(S.comSeller, "Todos os vendedores")}</select>` : ""}
    ${d.teams.length ? `<select class="select-pill" id="com-team" aria-label="Filtrar por equipe">
      <option value="">Todas as equipes</option>
      ${d.teams.map((t) => `<option value="${esc(t.id)}" ${t.id === S.comTeam ? "selected" : ""}>${esc(t.name)}</option>`).join("")}</select>` : ""}
    ${(d.administradoras || []).length ? `<select class="select-pill" id="com-adm" aria-label="Filtrar por administradora">
      <option value="">Todas as administradoras</option>
      ${d.administradoras.map((a) => `<option value="${esc(a.id)}" ${a.id === S.comAdm ? "selected" : ""}>${esc(a.name)}</option>`).join("")}</select>` : ""}
    <select class="select-pill" id="com-code" aria-label="Filtrar por código">${optionsHtml(SALE_CODES, S.comCode, "Todos os códigos")}</select>
    <select class="select-pill" id="com-status" aria-label="Filtrar por situação">
      <option value="">Todas as situações</option>
      ${Object.entries(COMMISSION_STATUS).map(([v, [label]]) =>
        `<option value="${v}" ${v === S.comStatus ? "selected" : ""}>${esc(label)}</option>`).join("")}
    </select>
    ${hasFilters ? `<button class="btn btn-ghost btn-sm" data-action="clear-commission-filters">Limpar filtros</button>` : ""}
  </div>
  ${ranking.length ? `<section class="card activity-rank commission-ranking" aria-label="Ranking de comissões">
    <h3>Ranking de comissões</h3>
    <p class="hint">Total de comissão por vendedor em ${esc(scopeLabel)}, separado do ranking de vendas. Canceladas não entram.</p>
    ${ranking.map((r, i) => {
      const seller = sellerById(r.sellerId);
      const team = seller && seller.teamId ? teamById(seller.teamId) : null;
      return `<div class="rank-row activity-row ${i === 0 && r.total > 0 ? "leader" : ""}">
        <span class="rank-pos p${Math.min(i + 1, 4)}">${i + 1}º</span>
        ${avatarHtml(seller || { name: sellerName(r.sellerId) }, "rank-avatar")}
        <div class="rank-who"><strong>${esc(sellerName(r.sellerId))}</strong>
          <small>${team ? esc(team.name) + " · " : "Sem equipe · "}${plural(r.count, "comissão", "comissões")}${r.semValor ? ` · ${plural(r.semValor, "sem valor", "sem valor")}` : ""}</small>
          ${r.total > 0 ? `<div class="rank-bar gold" role="img" aria-label="${esc(sellerName(r.sellerId))}: ${fmtMoney(r.total)} de comissão"><div style="width:${(r.total / rankingMax) * 100}%"></div></div>` : ""}</div>
        <div class="rank-val"><strong>${fmtMoney(r.netTotal || 0)}</strong><small class="muted"> líquida · bruta ${fmtMoney(r.total)}</small></div>
      </div>`;
    }).join("")}
  </section>` : ""}
  ${listed.length ? `<div class="grid grid-2" style="margin-top:16px">${pagedSlice("comissoes", [S.comPeriod, S.comWeek, S.comSeller, S.comTeam, S.comAdm, S.comCode, S.comStatus, S.month].join("|"), listed).map(commissionCardHtml).join("")}</div>${showMoreHtml("comissoes", listed.length)}`
    : all.length
      ? emptyState("Nenhuma comissão com esses filtros", "Ajuste o mês ou limpe os filtros para ver as demais comissões.", "comissoes",
          `<button class="btn btn-gold btn-sm" data-action="clear-commission-filters">Limpar filtros</button>`)
      : emptyState("Nenhuma comissão ainda",
          "Quando o administrativo aprovar a primeira venda, a comissão nasce aqui, a receber.",
          "comissoes", "")}`;
}

/* ============================================================
   BORDERÔ — SÓ DO GESTOR
   Borderô da empresa (para pagar o representante) + folha de
   pagamento/recibo por vendedor + repasse editável + ajuste
   manual com motivo. Administrativo e vendedor não veem a aba
   e o servidor recusa (403) /api/bordero, folha, repasse,
   ajuste e pagamento em lote. Comissões também é só do gestor.
   ============================================================ */
const sellerShareOf = (sellerId) => {
  const seller = sellerById(sellerId);
  const n = seller ? Number(seller.commissionSharePercent) : NaN;
  return Number.isFinite(n) && n >= 0 && n <= 100 ? n : 100;
};
const commissionSellerAmount = (c) => c.sellerAmount != null ? c.sellerAmount
  : c.amount == null ? null : Math.round(c.amount * sellerShareOf(c.sellerId)) / 100;
const borderoPeriodLabel = (period, week) => periodScopeLabel(period || "semana", week);
const rowDueLabel = (r) => dueDateLabel(r, r.periodicity);
function borderoQueryString() {
  const q = new URLSearchParams({
    period: S.borPeriod, week: S.borWeek, month: S.month,
    sellerId: S.borSeller, teamId: S.borTeam, administradoraId: S.borAdm,
    code: S.borCode, status: S.borStatus
  });
  return q.toString();
}
function folhaSellerId() {
  const sellers = D().sellers || [];
  if (S.paySeller && dataIndex().sellers.has(S.paySeller)) return S.paySeller;
  const payable = new Set();
  for (const c of D().commissions || []) if (c.status === "recebida") payable.add(c.sellerId);
  const withPayable = sellers.find((s) => payable.has(s.id));
  return (withPayable || sellers[0] || {}).id || "";
}
function folhaQueryString() {
  const q = new URLSearchParams({
    period: S.payPeriod, week: S.payWeek, month: S.month, sellerId: folhaSellerId()
  });
  return q.toString();
}
let borderoLoading = false;
let borderoPrefetchTimer = null;
let borderoFailedKey = "";
let borderoFailedAt = 0;
/* Cache do borderô/folha/folha mensal: invalidateBordero marca
   "velho" sem apagar chaves/dados. A pré-carga em segundo plano
   respeita um TTL (não dispara 3 chamadas a cada festa/refresh);
   abrir Borderô busca na hora se estiver velho, e Comissões
   agenda a pré-carga ao abrir. */
let borderoStale = true;
let borderoFetchedAt = 0;
const BORDERO_PREFETCH_TTL_MS = 5 * 60 * 1000;
function borderoCacheFresh() {
  return !borderoStale && S.borderoData && S.folhaData && S.payrollData
    && S.borderoKey === borderoQueryString()
    && S.folhaKey === folhaQueryString()
    && S.payrollKey === S.payrollMonth;
}
function borderoIsLoading() {
  return borderoLoading || borderoStale || !S.borderoData
    || S.borderoKey !== borderoQueryString()
    || (folhaSellerId() && S.folhaKey !== folhaQueryString())
    || !S.payrollData || S.payrollKey !== S.payrollMonth;
}
function scheduleBorderoPrefetch() {
  /* Gestor: aquece borderô/folha em segundo plano depois de renderizar,
     para a troca para a aba Borderô não esperar 3 chamadas ao servidor
     (no link de teste gratuito isso era a travada percebida). Com
     cache recente (mesmo marcado velho por um refresh/festa), a
     pré-carga espera o TTL: nada de 3 chamadas a cada comemoração. */
  if (!isGestor() || borderoLoading || borderoPrefetchTimer) return;
  if (borderoCacheFresh()) return;
  if (borderoStale && S.borderoData && S.folhaData && S.payrollData
    && S.borderoKey === borderoQueryString()
    && S.folhaKey === folhaQueryString()
    && S.payrollKey === S.payrollMonth
    && Date.now() - borderoFetchedAt < BORDERO_PREFETCH_TTL_MS) return;
  const generation = sessionGeneration;
  const run = () => {
    borderoPrefetchTimer = null;
    if (generation !== sessionGeneration || !S.user) return;
    ensureBorderoData({ prefetch: true });
  };
  borderoPrefetchTimer = typeof requestIdleCallback === "function"
    ? requestIdleCallback(run, { timeout: 1500 }) : setTimeout(run, 600);
}
function ensureBorderoData(opts) {
  if (!isGestor() || borderoLoading) return;
  const bKey = borderoQueryString(), fKey = folhaQueryString(), pKey = S.payrollMonth;
  if (borderoCacheFresh()) return;
  /* Pré-carga com cache recente das mesmas chaves: espera o TTL.
     Abertura do Borderô (sem opts.prefetch) busca na hora. */
  if (opts && opts.prefetch && borderoStale && S.borderoData && S.folhaData
    && S.payrollData && S.borderoKey === bKey && S.folhaKey === fKey
    && S.payrollKey === pKey
    && Date.now() - borderoFetchedAt < BORDERO_PREFETCH_TTL_MS) return;
  /* Falha recente com as mesmas chaves: não martela o servidor em
     loop; o botão "Tentar de novo" limpa a trava. */
  const failKey = bKey + "|" + fKey + "|" + pKey;
  if (failKey === borderoFailedKey && Date.now() - borderoFailedAt < 20000) return;
  const generation = sessionGeneration;
  const userId = S.user.id;
  borderoLoading = true;
  Promise.all([
    api("/api/bordero?" + bKey),
    folhaSellerId() ? api("/api/bordero/folha?" + fKey) : Promise.resolve(null),
    api("/api/bordero/folha-mensal?month=" + encodeURIComponent(pKey))
  ]).then(([bordero, folha, payroll]) => {
    /* Sessão trocou durante a busca: resposta velha não repovoa a
       sessão seguinte (nem com dados do gestor anterior). */
    if (generation !== sessionGeneration || !S.user || S.user.id !== userId) return;
    /* Filtro/mês mudou durante a busca: resposta velha descarta e
     * o finally rebusca com as chaves atuais (sem tela errada). */
    if (bKey !== borderoQueryString() || fKey !== folhaQueryString() || pKey !== S.payrollMonth) return;
    S.borderoData = bordero; S.folhaData = folha; S.payrollData = payroll;
    S.borderoKey = bKey; S.folhaKey = fKey; S.payrollKey = pKey; S.borderoError = "";
    borderoStale = false;
    borderoFetchedAt = Date.now();
  }).catch((e) => {
    if (generation !== sessionGeneration || !S.user || S.user.id !== userId) return;
    if (e && e.sessionEnded) return;
    S.borderoError = userErrorMessage(e);
    borderoFailedKey = failKey; borderoFailedAt = Date.now();
  })
    .finally(() => {
      borderoLoading = false;
      if (!S.user) return;
      if (S.tab === "bordero" && isGestor()) renderApp();
      else scheduleBorderoPrefetch();
    });
}
function invalidateBordero() {
  /* Marca velho p/ próxima abertura buscar; chaves/dados ficam p/
     a pré-carga decidir pelo TTL sem martelar o servidor. */
  borderoStale = true;
  borderoFailedKey = ""; borderoFailedAt = 0;
}

/* Impressão A4 preto/dourado (mesma base da ficha cadastral). */
function doPrintSheet(html) {
  let printRoot = $("#print-root");
  if (!printRoot) {
    printRoot = document.createElement("div");
    printRoot.id = "print-root";
    document.body.appendChild(printRoot);
  }
  printRoot.innerHTML = html;
  document.body.classList.add("printing-ficha", "printing-bordero");
  const printToken = String(Date.now()) + "-" + Math.random();
  printRoot.dataset.printToken = printToken;
  const cleanup = () => {
    document.body.classList.remove("printing-ficha", "printing-bordero");
    window.removeEventListener("afterprint", cleanup);
    if (printRoot.dataset.printToken === printToken) printRoot.innerHTML = "";
  };
  window.addEventListener("afterprint", cleanup);
  setTimeout(() => { window.print(); setTimeout(cleanup, 600); }, 60);
}
function printSheetShell(title, sub, meta, bodyHtml, footNote, signLabel) {
  return `<div class="print-sheet print-bordero-sheet">
    <header><div class="print-logo"><img src="${esc(brandLogoUrl())}" alt="${esc(companyName())}" width="880" height="579"></div></header>
    <h1>${esc(title)}</h1>
    <p class="print-sub">${esc(sub)}</p>
    <table class="print-meta">${meta.map(([k, v]) =>
      `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`).join("")}</table>
    ${bodyHtml}
    ${footNote ? `<p class="print-note">${esc(footNote)}</p>` : ""}
    <div class="print-sign">
      <div><span></span><small>${esc(signLabel)}</small></div>
      <div><span></span><small>Data</small></div>
    </div>
    <footer>${esc(companyName())} · Realizando sonhos, conquistando você!</footer>
  </div>`;
}
const cartaCell = (r) => `${fmtMoney(r.cardTotal)}${r.baseType === "liquida"
  ? `<br><small>base líquida ${fmtMoney(r.baseValue)}</small>` : ""}`;
const grupoCota = (r) => `Grupo ${r.group || "—"} · Cota ${r.quota || "—"}`;
const clienteCell = (r) => `${esc(r.clientName)}${r.isAdjustment
  ? `<br><small>Ajuste de diferença${r.adjustmentReason ? ": " + esc(r.adjustmentReason) : ""}</small>` : ""}`;

function borderoSealGuard() {
  if (borderoIsLoading()) {
    toast("Aguarde o borderô carregar antes de gerar o documento.", true);
    return false;
  }
  const data = S.borderoData;
  if (!data || !data.rows.length) {
    toast("Nenhuma comissão com valor neste filtro para o borderô.", true);
    return false;
  }
  if (!data.seal) {
    toast("Borderô bloqueado: confira o checklist e sele a conferência antes de gerar/enviar, para não mandar borderô errado e atrasar o pagamento.", true);
    return false;
  }
  return true;
}
function printBordero() {
  const data = S.borderoData;
  if (!borderoSealGuard()) return;
  const rowsHtml = data.groups.map((g) => `
    ${g.rows.map((r) => `<tr>
      <td>${esc(r.sellerName)}</td><td>${clienteCell(r)}</td>
      <td>${esc(grupoCota(r))}</td><td>${r.code ? "Código " + r.code : "—"}</td>
      <td>${r.installment}ª de ${r.installmentCount}${r.anticipated ? " · antecipada" : ""}<br><small>${esc(rowDueLabel(r))} · ${esc((INSTALLMENT_STATUS[r.installmentStatus] || [r.installmentStatus])[0])}<br>${r.assemblyConfirmed ? "Assembleia " + fmtDate(r.assemblyDate) + " · pronto p/ enviar" : "Aguardando assembleia"}</small></td>
      <td class="num">${cartaCell(r)}</td><td class="num">${fmtPercent(r.percent)}</td>
      <td class="num">${fmtMoney(grossOf(r))}</td>
      <td class="num">−${fmtMoney(taxOf(r))}<br><small>${fmtPercent(taxPercentOf(r))}</small></td>
      <td class="num"><strong>${fmtMoney(netOf(r))}</strong></td></tr>`).join("")}
    <tr class="print-subtotal"><td colspan="5">Subtotal · ${esc(g.sellerName)}</td>
      <td class="num">${fmtMoney(g.cardTotal)}</td><td></td>
      <td class="num">${fmtMoney(g.grossAmount != null ? g.grossAmount : g.amount)}</td>
      <td class="num">−${fmtMoney(g.taxAmount || 0)}</td>
      <td class="num">${fmtMoney(g.netAmount || 0)}</td></tr>`).join("");
  const body = `<table class="print-bordero-table"><thead><tr>
      <th>Vendedor</th><th>Cliente</th><th>Grupo / Cota</th><th>Código</th><th>Parcela de comissão</th>
      <th class="num">Carta vendida</th><th class="num">Percentual</th><th class="num">Comissão bruta</th>
      <th class="num">Imposto do CNPJ</th><th class="num">Líquida a receber</th>
    </tr></thead><tbody>${rowsHtml}
    <tr class="print-total"><td colspan="5">TOTAL GERAL · ${plural(data.totals.count, "parcela", "parcelas")} · ${plural(data.totals.sales, "venda", "vendas")}</td>
      <td class="num">${fmtMoney(data.totals.cardTotal)}</td><td></td>
      <td class="num">${fmtMoney(data.totals.grossAmount != null ? data.totals.grossAmount : data.totals.amount)}</td>
      <td class="num">−${fmtMoney(data.totals.taxAmount || 0)}</td>
      <td class="num">${fmtMoney(data.totals.netAmount || 0)}</td></tr></tbody></table>
    <p class="print-note">Previstas líquidas: ${fmtMoney(data.totals.previstasNet || 0)} (bruta ${fmtMoney(data.totals.previstas)}) · Recebidas líquidas: ${fmtMoney(data.totals.recebidasNet || 0)} (bruta ${fmtMoney(data.totals.recebidas)}) · Pagas líquidas: ${fmtMoney(data.totals.pagasNet || 0)} (bruta ${fmtMoney(data.totals.pagas)}). Imposto do CNPJ descontado pela administradora, padrão 6% editável.</p>`;
  doPrintSheet(printSheetShell("Borderô de Comissões",
    "Comissões a pagar ao representante · Emitido em " + fmtDateTime(new Date().toISOString()),
    [["Representante", `${S.user.name} / SS Capital Prime`],
     ["Administradora", data.administradoraName],
     ["Período", borderoPeriodLabel(S.borPeriod, S.borWeek)],
     ["Conferido pelo gestor", `${data.seal.checkedByName} em ${fmtDateTime(data.seal.checkedAt)}${data.seal.overrideReason ? " · liberação com motivo: " + data.seal.overrideReason : ""}`]],
    body,
    data.semValorCount
      ? `${plural(data.semValorCount, "comissão sem grade ficou", "comissões sem grade ficaram")} fora deste borderô até a grade ser cadastrada.`
      : "Valores conferidos pelo CRM SS Capital Prime a partir das vendas aprovadas pelo administrativo.",
    "Assinatura do representante"));
}
function printFolha() {
  const folha = S.folhaData;
  if (!folha) { toast("Selecione um vendedor para a folha.", true); return; }
  const paying = folha.aPagar.length > 0;
  const rows = paying ? folha.aPagar : folha.pagas;
  if (!rows.length) { toast("Nenhuma comissão a pagar ou paga neste período para este vendedor.", true); return; }
  const total = paying ? folha.totals.aPagar : folha.totals.pagas;
  const rowsHtml = rows.map((r) => `<tr>
      <td>${clienteCell(r)}</td><td>${esc(grupoCota(r))}</td>
      <td>${r.code ? "Código " + r.code : "—"}</td>
      <td>${r.installment}ª de ${r.installmentCount}</td>
      <td class="num">${cartaCell(r)}</td><td class="num">${fmtPercent(r.percent)}</td>
      <td class="num"><strong>${fmtMoney(r.sellerAmount)}</strong></td>
      <td>${paying ? "A pagar" : "Paga em " + fmtDate(r.paidAt)}</td></tr>`).join("");
  const body = `<table class="print-bordero-table"><thead><tr>
      <th>Cliente</th><th>Grupo / Cota</th><th>Código</th><th>Parcela</th>
      <th class="num">Carta vendida</th><th class="num">Percentual</th>
      <th class="num">Comissão do vendedor</th><th>Situação</th>
    </tr></thead><tbody>${rowsHtml}
    <tr class="print-total"><td colspan="6">${paying ? "TOTAL A PAGAR" : "TOTAL PAGO"} · ${plural(rows.length, "parcela", "parcelas")}</td>
      <td class="num">${fmtMoney(total)}</td><td></td></tr></tbody></table>
    <p class="print-note">${paying
      ? `Declaro que recebi da SS Capital Prime o valor de ${fmtMoney(total)}, referente às comissões acima.`
      : `Comissões já pagas ao vendedor no período, conforme registros do CRM.`}</p>`;
  doPrintSheet(printSheetShell(paying ? "Folha de Pagamento — Recibo de Comissões" : "Recibo de Comissões Pagas",
    "Emitido em " + fmtDateTime(new Date().toISOString()),
    [["Vendedor", folha.seller.name],
     ["Período das parcelas", borderoPeriodLabel(S.payPeriod, S.payWeek)],
     ["Mês da meta (premiação/salário)", monthLabel(folha.awardMonth || S.month)],
     ["Salário mínimo + premiação + gratificação linear", fmtMoney(folha.totals.remuneration || 0)],
     ...(folha.awards || []).flatMap((a) => a.hitGoal && a.awardTotalAmount != null
       ? [[a.administradoraName + " · salário mínimo", fmtMoney(a.salaryComponent || 0)],
          [a.administradoraName + " · premiação (" + fmtPercent(a.awardPercent || 0) + " de " + fmtMoney(a.sold) + " = " + fmtMoney(a.awardTotalAmount) + " − salário)", fmtMoney(a.bonusAmount || 0)]]
       : a.minimumWage != null && !a.hitGoal
         ? [[a.administradoraName + " · salário mínimo", fmtMoney(a.minimumWage)]] : []),
     ...(folha.linearBonus && folha.linearBonus.amount
       ? [["Gratificação linear", fmtMoney(folha.linearBonus.amount)]] : []),
     ...(folha.awards || []).map((a) => [a.administradoraName + " vendido no mês da meta",
       fmtMoney(a.sold) + (a.minSold == null ? "" : a.hitGoal ? " · meta batida" : " · meta não batida")])],
    body, "", "Assinatura do vendedor"));
}

/* CSV pt-BR (ponto e vírgula, decimal com vírgula) p/ a empresa conferir. */
const csvCell = (v) => {
  let text = String(v == null ? "" : v);
  /* Guarda anti-fórmula p/ texto (=, +, @, - seguido de não-número);
     número negativo formatado (-1.234,50) vai sem apóstrofo. */
  const isNumber = /^-?\d{1,3}(\.\d{3})*(,\d+)?%?$/.test(text.trim())
    || /^-?\d+(,\d+)?%?$/.test(text.trim());
  if (!isNumber && /^\s*[=+@-]/.test(text)) text = "'" + text;
  return /[";\n]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
};
const csvMoney = (v) => (Number(v) || 0).toLocaleString("pt-BR",
  { minimumFractionDigits: 2, maximumFractionDigits: 2 });
function downloadCsv(filename, lines) {
  const blob = new Blob(["\ufeff" + lines.map((l) => l.map(csvCell).join(";")).join("\r\n")],
    { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}
function downloadBorderoCsv() {
  const data = S.borderoData;
  if (!borderoSealGuard()) return;
  const lines = [
    ["Borderô de Comissões — SS Capital Prime"],
    ["Representante", `${S.user.name} / SS Capital Prime`],
    ["Administradora", data.administradoraName],
    ["Período", borderoPeriodLabel(S.borPeriod, S.borWeek)],
    ["Conferido pelo gestor", `${data.seal.checkedByName} em ${fmtDateTime(data.seal.checkedAt)}`],
    ...(data.seal.overrideReason
      ? [["Liberação com motivo registrado", data.seal.overrideReason]] : []),
    [],
    ["Vendedor", "Cliente", "Grupo", "Cota", "Código", "Segmento", "Parcela de comissão",
     "Previsão", "Antecipada", "Carta vendida",
     "Base de cálculo", "Valor da base", "Percentual da parcela", "Percentual total", "Comissão bruta",
     "Imposto do CNPJ (%)", "Desconto de imposto", "Líquida a receber",
     "Repasse do vendedor", "Valor do vendedor", "Situação", "Data da venda",
     "Assembleia", "Borderô"]
  ];
  for (const g of data.groups) {
    for (const r of g.rows) {
      lines.push([r.sellerName, r.clientName + (r.isAdjustment ? " (ajuste de diferença)" : ""),
        r.group, r.quota, r.code ? "Código " + r.code : "",
        SEGMENTS[r.segment] || r.segment || "", `${r.installment} de ${r.installmentCount}`,
        rowDueLabel(r), r.anticipated ? "Sim: " + (r.anticipationReason || "") : "",
        csvMoney(r.cardTotal),
        COMMISSION_BASE_LABEL[r.baseType] || "Carta total", csvMoney(r.baseValue),
        r.percent == null ? "" : csvMoney(r.percent) + "%",
        r.totalPercent == null ? "" : csvMoney(r.totalPercent) + "%", csvMoney(grossOf(r)),
        csvMoney(taxPercentOf(r)) + "%", csvMoney(taxOf(r)), csvMoney(netOf(r)),
        fmtPercent(r.sellerPercent), csvMoney(r.sellerAmount),
        (INSTALLMENT_STATUS[r.installmentStatus] || [r.installmentStatus])[0], fmtDate(r.saleDate),
        r.assemblyDate ? fmtDate(r.assemblyDate) : "",
        r.assemblyConfirmed ? "Pronto para enviar" : "Aguardando assembleia"]);
    }
    lines.push([`Subtotal · ${g.sellerName}`, "", "", "", "", "", "", "", "",
      csvMoney(g.cardTotal), "", "", "", "",
      csvMoney(g.grossAmount != null ? g.grossAmount : g.amount), "",
      csvMoney(g.taxAmount || 0), csvMoney(g.netAmount || 0), "",
      csvMoney(g.sellerAmount), "", ""]);
  }
  lines.push(["TOTAL GERAL", "", "", "", "", "", "", "", "", csvMoney(data.totals.cardTotal),
    "", "", "", "", csvMoney(data.totals.grossAmount != null ? data.totals.grossAmount : data.totals.amount),
    "", csvMoney(data.totals.taxAmount || 0), csvMoney(data.totals.netAmount || 0),
    "", csvMoney(data.totals.sellerAmount), "", ""]);
  lines.push(["Previstas (bruta / imposto / líquida)", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    csvMoney(data.totals.previstas), "", csvMoney(data.totals.previstasTax || 0),
    csvMoney(data.totals.previstasNet || 0), "", "", "", ""]);
  lines.push(["Recebidas (bruta / imposto / líquida)", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    csvMoney(data.totals.recebidas), "", csvMoney(data.totals.recebidasTax || 0),
    csvMoney(data.totals.recebidasNet || 0), "", "", "", ""]);
  if (data.semValorCount) lines.push([],
    [`Aviso: ${data.semValorCount} comissão(ões) sem grade ficaram fora do borderô.`]);
  downloadCsv(`bordero-ss-capital-prime-${S.borPeriod === "semana" ? "semana-" + weekStartMonday(S.borWeek) : S.borPeriod === "todos" ? "todos-os-periodos" : S.month}.csv`, lines);
  toast("Planilha do borderô baixada.");
}

function payAllModal() {
  if (borderoIsLoading()) { toast("Aguarde a folha carregar antes de pagar.", true); return; }
  const folha = S.folhaData;
  if (!folha || !folha.aPagar.length) { toast("Nenhuma comissão recebida aguardando pagamento nesta folha.", true); return; }
  const root = openModal("Marcar todas como pagas",
    `Pagar ${fmtMoney(folha.totals.aPagar)} para ${folha.seller.name} (${plural(folha.aPagar.length, "parcela recebida", "parcelas recebidas")}).`,
    `<form id="pay-all-form" novalidate><div class="form-grid">
      ${field("Data do pagamento", dateIn("pay-all-date", todaySP()),
        { id: "pay-all-date", required: true, full: true, help: "Todas as parcelas da folha recebem esta data." })}
    </div><div id="form-error" style="margin-top:16px"></div>
    <div class="modal-actions"><button type="button" class="btn btn-ghost" data-cancel>Cancelar</button>
    <button type="submit" class="btn btn-gold">Confirmar pagamento</button></div></form>`);
  $("[data-cancel]", root).addEventListener("click", requestCloseModal);
  wireForm("pay-all-form", (form) => ({ date: val(form, "pay-all-date") }),
    async (data) => {
      await post("/api/commissions/pay-all", {
        sellerId: folha.seller.id, ids: folha.aPagar.map((r) => r.id), date: data.date
      });
      invalidateBordero();
    },
    `Folha paga: ${fmtMoney(folha.totals.aPagar)} para ${folha.seller.name}.`);
}
function adjustCommissionModal(commission) {
  if (!commission) return;
  const lead = leadById(commission.leadId);
  const paid = commission.status === "paga";
  const root = openModal("Ajustar valor da comissão",
    `${(lead && lead.name) || commission.clientName || "Cliente"} · Vendedor: ${sellerName(commission.sellerId)}` +
    (paid ? ". Esta comissão já foi paga: ela fica congelada e o ajuste vira um lançamento de diferença a receber." : "."),
    `<form id="commission-adjust-form" novalidate><div class="form-grid">
      ${field("Novo valor da comissão bruta (total)", moneyIn("adj-amount", commission.amount, { signed: true }),
        { id: "adj-amount", required: true, money: true,
          help: `Pode ser negativo (diferença a devolver): digite o sinal de menos antes do valor. Imposto do CNPJ de ${fmtPercent(taxPercentOf(commission))} é descontado por cima: hoje bruta ${fmtMoney(grossOf(commission))} − imposto ${fmtMoney(taxOf(commission))} = líquida ${fmtMoney(netOf(commission))}.` })}
      ${field("Novo valor do vendedor", moneyIn("adj-seller-amount", commissionSellerAmount(commission), { signed: true }),
        { id: "adj-seller-amount", money: true, help: "Pode ser negativo junto com a diferença. Apague para recalcular pelo repasse do vendedor." })}
      ${field("Motivo do ajuste", `<textarea id="adj-reason" name="adj-reason" rows="3" placeholder="Ex.: administradora pagou código diferente do previsto"></textarea>`,
        { id: "adj-reason", required: true, full: true })}
    </div><div id="form-error" style="margin-top:16px"></div>
    <div class="modal-actions"><button type="button" class="btn btn-ghost" data-cancel>Cancelar</button>
    <button type="submit" class="btn btn-gold">${paid ? "Lançar diferença" : "Salvar ajuste"}</button></div></form>`);
  $("[data-cancel]", root).addEventListener("click", requestCloseModal);
  wireForm("commission-adjust-form", (form) => ({
      amount: parseMoney(val(form, "adj-amount")),
      sellerAmount: val(form, "adj-seller-amount") ? parseMoney(val(form, "adj-seller-amount")) : null,
      reason: val(form, "adj-reason")
    }),
    async (data) => {
      if (!data.reason) throw new Error("Informe o motivo do ajuste da comissão.");
      const r = await post(`/api/commissions/${commission.id}/adjust`, data);
      invalidateBordero();
      return r;
    },
    paid ? "Diferença lançada a receber, sem mexer na comissão já paga." : "Comissão ajustada com motivo registrado.");
}

const payrollKindLabel = (row) => {
  const promove = row && row.promove;
  if (!promove) return "Salário / premiação";
  if (promove.remunerationKind === "salario_mais_premiacao") return "Salário mínimo + premiação";
  if (promove.remunerationKind === "premiacao_mais_salario") return "Salário mínimo + premiação";
  if (promove.remunerationKind === "premiacao") return "Premiação";
  if (promove.remunerationKind === "premiacao_sem_percentual") return "Premiação sem percentual cadastrado";
  if (promove.remunerationKind === "salario_minimo") return "Salário mínimo";
  return "Sem regra cadastrada";
};
/* Fotografia gravada na baixa (payrollPayments): se o payload
   trouxer o detalhe pago (payment/paidSnapshot/snapshot ou a lista
   payrollPayments), o recibo usa ELE nas linhas; sem detalhe, usa
   os valores atuais e uma linha de diferença fecha com o total
   pago. (Servidor hoje grava awards/linearBonus na baixa, mas a
   linha da folha só expõe total/paidAt/paymentId.) */
function payrollPaidSnapshot(row, payroll) {
  if (!row || row.status !== "paga") return null;
  const fromList = (payroll && payroll.payrollPayments || [])
    .find((pay) => pay && pay.sellerId === row.sellerId
      && (!pay.month || pay.month === payroll.month));
  const snap = row.payment || row.paidSnapshot || row.snapshot
    || row.paymentSnapshot || fromList || null;
  if (!snap) return null;
  const awards = Array.isArray(snap.awards) ? snap.awards : null;
  const linearBonus = snap.linearBonus && typeof snap.linearBonus === "object"
    ? snap.linearBonus
    : snap.linearBonusAmount != null
      ? { sold: null, percent: null, eligible: null, amount: snap.linearBonusAmount }
      : null;
  if (!awards && !linearBonus) return null;
  return { awards: awards || row.awards || [], linearBonus: linearBonus || row.linearBonus };
}
function printMonthlyPayrollReceipt(sellerId) {
  const payroll = S.payrollData;
  const row = payroll && (payroll.rows || []).find((r) => r.sellerId === sellerId);
  if (!row) { toast("Selecione um colaborador da folha mensal.", true); return; }
  const snapshot = payrollPaidSnapshot(row, payroll);
  const receiptAwards = snapshot ? snapshot.awards : (row.awards || []);
  const receiptLinear = snapshot ? snapshot.linearBonus : row.linearBonus;
  const awardRows = receiptAwards.map((a) => `<tr>
      <td>${esc(a.administradoraName)}</td>
      <td class="num">${fmtMoney(a.sold)}</td>
      <td>${a.minSold == null ? "Sem meta cadastrada" : a.hitGoal
        ? `Meta mensal de ${fmtMoney(a.minSold)} batida · ${fmtPercent(a.awardPercent || 0)} sobre o vendido no mês = ${fmtMoney(a.awardTotalAmount || 0)} no total` : `Meta mensal de ${fmtMoney(a.minSold)} não batida · só salário mínimo`}</td>
      <td class="num"><strong>${fmtMoney(a.remunerationAmount || 0)}</strong></td></tr>
    ${a.hitGoal && a.awardTotalAmount != null ? `<tr><td colspan="3">&nbsp;&nbsp;Salário mínimo</td>
      <td class="num">${fmtMoney(a.salaryComponent || 0)}</td></tr>
    <tr><td colspan="3">&nbsp;&nbsp;Premiação (diferença acima do salário mínimo)</td>
      <td class="num">${fmtMoney(a.bonusAmount || 0)}</td></tr>` : ""}`).join("");
  const body = `<table class="print-bordero-table"><thead><tr>
      <th>Administradora</th><th class="num">Vendido no mês</th><th>Meta mensal</th>
      <th class="num">Salário / premiação</th>
    </tr></thead><tbody>${awardRows}
    <tr><td>Gratificação linear (sem adesão)</td>
      <td class="num">${receiptLinear.sold == null ? "—" : fmtMoney(receiptLinear.sold)}</td>
      <td>${receiptLinear.eligible == null
        ? "Conforme a baixa registrada"
        : receiptLinear.eligible ? fmtPercent(receiptLinear.percent || 0) + " por bater a meta mensal da Promove" : "Não entra sem bater a meta mensal da Promove"}</td>
      <td class="num"><strong>${fmtMoney(receiptLinear.amount)}</strong></td></tr>
    ${(() => {
      const linesTotal = Math.round((receiptAwards.reduce(
        (t, a) => t + (Number(a.remunerationAmount) || 0), 0)
        + (Number(receiptLinear.amount) || 0)) * 100) / 100;
      const diff = Math.round(((Number(row.total) || 0) - linesTotal) * 100) / 100;
      return diff !== 0 ? `<tr><td colspan="3">${snapshot
        ? "Ajuste de fechamento da fotografia da baixa"
        : row.status === "paga"
          ? "Diferença entre o total pago na baixa e os valores atuais recalculados"
          : "Ajuste de fechamento"}</td>
      <td class="num"><strong>${fmtMoney(diff)}</strong></td></tr>` : "";
    })()}
    <tr class="print-total"><td colspan="3">TOTAL ${row.status === "paga" ? "PAGO" : "A PAGAR"} · ${esc(row.sellerName)}</td>
      <td class="num">${fmtMoney(row.total)}</td></tr></tbody></table>
    <p class="print-note">${row.status === "paga"
      ? `Declaro que recebi da SS Capital Prime o valor de ${fmtMoney(row.total)}, referente à folha de ${monthLabel(payroll.month)}, paga em ${fmtDate(row.paidAt)}.`
      : `Folha de ${monthLabel(payroll.month)} a pagar em ${fmtDate(payroll.dueDate)} (dia 1º), tendo caixa.`}</p>`;
  doPrintSheet(printSheetShell("Recibo da Folha Mensal",
    "Fechamento de " + monthLabel(payroll.month) + " · Emitido em " + fmtDateTime(new Date().toISOString()),
    [["Colaborador", row.sellerName],
     ["Mês de fechamento", monthLabel(payroll.month)],
     ["Pagamento previsto", fmtDate(payroll.dueDate) + " (dia 1º)"],
     ["Situação", row.status === "paga" ? "Paga em " + fmtDate(row.paidAt) : "A pagar"],
     ["Total", fmtMoney(row.total)]],
    body, "", "Assinatura do colaborador"));
}
function payMonthlyPayrollModal(sellerId) {
  const payroll = S.payrollData;
  if (!payroll) return;
  const row = sellerId ? (payroll.rows || []).find((r) => r.sellerId === sellerId) : null;
  const targets = row ? [row] : (payroll.rows || []).filter((r) => r.status !== "paga");
  if (!targets.length) { toast("A folha mensal já está toda paga.", true); return; }
  const total = targets.reduce((t, r) => t + (Number(r.total) || 0), 0);
  const root = openModal(row ? "Marcar folha do colaborador como paga" : "Marcar folha mensal como paga",
    `${row ? row.sellerName : plural(targets.length, "colaborador", "colaboradores")} · fechamento de ${monthLabel(payroll.month)} · total ${fmtMoney(total)}.`,
    `<form id="payroll-pay-form" novalidate><div class="form-grid">
      ${field("Data do pagamento", dateIn("payroll-pay-date", todaySP()),
        { id: "payroll-pay-date", required: true, full: true, help: "A baixa guarda os valores pagos nesta data." })}
    </div><div id="form-error" style="margin-top:16px"></div>
    <div class="modal-actions"><button type="button" class="btn btn-ghost" data-cancel>Cancelar</button>
    <button type="submit" class="btn btn-gold">Confirmar pagamento</button></div></form>`);
  $("[data-cancel]", root).addEventListener("click", requestCloseModal);
  wireForm("payroll-pay-form", (form) => ({ date: val(form, "payroll-pay-date") }),
    async (data) => {
      const r = await post("/api/bordero/folha-mensal/pagar", {
        month: payroll.month, sellerId: row ? row.sellerId : "", date: data.date
      });
      S.payrollData = r.payroll; S.payrollKey = S.payrollMonth;
      invalidateBordero();
      return r;
    },
    row ? `Folha de ${row.sellerName} marcada como paga.` : "Folha mensal marcada como paga.");
}
function monthlyPayrollHtml() {
  const payroll = S.payrollData;
  const loading = !payroll || S.payrollKey !== S.payrollMonth || borderoStale;
  return `<section class="card bordero-card" aria-label="Folha mensal do dia 1º">
    <h3>Folha mensal — pagamento no dia 1º</h3>
    <p class="hint">Fecha o mês anterior: meta de R$ 350.000,00 na Promove é <strong>por mês</strong>.
      Quem bate ganha 0,6% sobre o total vendido no mês (R$ 350.000,00 × 0,6% = R$ 2.100,00 no total: salário mínimo de R$ 1.621,00 + premiação de R$ 479,00; vendendo mais, ganha mais). Abaixo da meta, só o salário mínimo. Batendo a meta mensal, soma a gratificação linear de 0,1%.
      O borderô da Promove continua semanal.</p>
    <div class="toolbar commission-filters" aria-label="Mês de fechamento da folha mensal">
      <input class="select-pill" type="month" id="payroll-month" value="${esc(S.payrollMonth)}" aria-label="Mês de fechamento da folha mensal">
      <span class="muted">Pagamento previsto: <strong>${payroll ? esc(fmtDate(payroll.dueDate)) : "dia 1º do mês seguinte"}</strong>, tendo caixa.</span>
    </div>
    ${loading ? `<p class="muted">Carregando a folha mensal…</p>` : payroll ? `
      <div class="alert-amber" role="status" style="margin-bottom:12px"><div>
        <strong>Caixa necessário para o dia 1º: ${fmtMoney(payroll.totals.caixaNecessario)}</strong>
        <p>Fechamento de ${esc(monthLabel(payroll.month))} · total geral ${fmtMoney(payroll.totals.totalGeral)} ·
          já pago ${fmtMoney(payroll.totals.totalPago)} · ${plural(payroll.totals.unpaidCount, "colaborador a pagar", "colaboradores a pagar")}.
          Comissão líquida recebida no mês (bruta ${fmtMoney(payroll.totals.commissionGrossReceived || 0)} − imposto do CNPJ ${fmtMoney(payroll.totals.commissionTaxReceived || 0)}):
          <strong>${fmtMoney(payroll.totals.commissionNetReceived || 0)}</strong> ·
          ${(payroll.totals.faltaParaFolha || 0) > 0
            ? `faltam <strong>${fmtMoney(payroll.totals.faltaParaFolha)}</strong> de líquido recebido para cobrir a folha toda`
            : `saldo após a folha: <strong>${fmtMoney(payroll.totals.saldoAposFolha || 0)}</strong>`}.
          O imposto não altera salário/premiação do colaborador; é referência de caixa, tendo caixa no dia 1º.</p>
      </div></div>
      <div class="bordero-totals">
        <div><span>Total geral da folha</span><strong>${fmtMoney(payroll.totals.totalGeral)}</strong></div>
        <div><span>Caixa necessário (a pagar)</span><strong>${fmtMoney(payroll.totals.caixaNecessario)}</strong></div>
        <div><span>Já pago</span><strong>${fmtMoney(payroll.totals.totalPago)}</strong></div>
        <div><span>Comissão líquida recebida no mês</span><strong>${fmtMoney(payroll.totals.commissionNetReceived || 0)}</strong></div>
        <div><span>Comissão líquida prevista no mês</span><strong>${fmtMoney(payroll.totals.commissionNetPrevisto || 0)}</strong></div>
        <div><span>${(payroll.totals.faltaParaFolha || 0) > 0 ? "Falta de líquido p/ folha" : "Saldo após a folha"}</span><strong>${fmtMoney((payroll.totals.faltaParaFolha || 0) > 0 ? payroll.totals.faltaParaFolha : (payroll.totals.saldoAposFolha || 0))}</strong></div>
        <div><span>Colaboradores</span><strong>${fmtNum(payroll.totals.paidCount)} pagos · ${fmtNum(payroll.totals.unpaidCount)} a pagar</strong></div>
      </div>
      ${payroll.rows.length ? `<div class="folha-rows">${payroll.rows.map((r) => `
        <div class="folha-row"><div class="who"><strong>${esc(r.sellerName)}</strong>
          <small>${r.promove ? `Promove no mês: ${fmtMoney(r.promove.sold)} · ${r.promove.hitGoal ? "meta mensal batida" : "faltam " + fmtMoney(r.promove.missingToGoal || 0) + " p/ a meta mensal"}` : "Sem Promove cadastrada"}
            · ${esc(payrollKindLabel(r))}: ${fmtMoney(r.awardTotal)}${r.promove && r.promove.hitGoal && r.promove.awardTotalAmount != null ? ` (${fmtPercent(r.promove.awardPercent || 0)} do vendido no mês: salário ${fmtMoney(r.promove.salaryComponent || 0)} + premiação ${fmtMoney(r.promove.bonusAmount || 0)})` : ""}
            · gratificação linear: ${fmtMoney(r.linearBonus.amount)}
            · ${r.status === "paga" ? "paga em " + fmtDate(r.paidAt) : "a pagar no dia 1º"}
            ${r.changedAfterPayment ? " · valores atuais diferem da baixa registrada" : ""}</small></div>
          <strong>${fmtMoney(r.total)}</strong>
          <button class="btn btn-ghost btn-sm" data-action="payroll-print" data-id="${esc(r.sellerId)}">Recibo</button>
          ${r.status === "paga"
            ? `<button class="btn btn-ghost btn-sm" data-action="payroll-undo" data-id="${esc(r.sellerId)}">Desfazer baixa</button>`
            : `<button class="btn btn-royal btn-sm" data-action="payroll-pay" data-id="${esc(r.sellerId)}">Marcar paga</button>`}
        </div>`).join("")}</div>`
        : `<p class="muted">Cadastre um vendedor na aba Equipe para montar a folha mensal.</p>`}
      <div class="record-actions">
        <button class="btn btn-gold btn-sm" data-action="payroll-pay-all" ${!payroll.totals.unpaidCount ? "disabled" : ""}>Marcar folha toda como paga</button>
      </div>` : `<p class="muted">Não consegui carregar a folha mensal.</p>`}
  </section>`;
}

const repasseDrafts = new Map(); /* rascunho do repasse por vendedor */
function repasseHtml() {
  const sellers = D().sellers || [];
  if (!sellers.length) return "";
  return `<section class="card bordero-card" aria-label="Repasse por vendedor">
    <h3>Referência interna por vendedor</h3>
    <p class="hint">Percentual de referência da comissão por vendedor (o pagamento ao vendedor é salário mínimo + premiação, acima). Em branco = 100%.
      Salvar recalcula as comissões ainda não pagas, sem mexer em ajuste manual nem em comissão já paga.</p>
    <div class="repasse-list">${sellers.map((seller) => `
      <div class="repasse-row">
        <div class="who"><strong>${esc(seller.name)}</strong>
          <small>Repasse atual: ${fmtPercent(sellerShareOf(seller.id))} da comissão</small></div>
        <div class="field repasse-field"><label for="share-${esc(seller.id)}">Repasse (%)</label>
          <input id="share-${esc(seller.id)}" data-share-seller="${esc(seller.id)}" inputmode="decimal" placeholder="100"
            value="${esc(repasseDrafts.has(seller.id)
              ? repasseDrafts.get(seller.id)
              : percentInputValue(seller.commissionSharePercent))}"
            aria-label="Percentual de repasse de ${esc(seller.name)}"></div>
        <button class="btn btn-gold btn-sm" data-action="commission-share-save" data-id="${esc(seller.id)}">Salvar repasse</button>
      </div>`).join("")}</div>
  </section>`;
}

/* Checklist de conferência do borderô: não mandar borderô errado
   para a Promove e atrasar pagamento do representante e dos
   funcionários. Bloqueio trava PDF/CSV até corrigir ou liberar
   com motivo editável; selo do gestor com data caduca se o
   borderô mudar depois de conferido. Só gestor. */
function borderoChecklistHtml(data) {
  if (!data || !data.checklist) return "";
  const checklist = data.checklist;
  const seal = data.seal;
  const stale = data.staleSeal;
  const iconFor = (item) => item.ok ? "✓" : item.blocking ? "⛔" : "⚠";
  return `<div class="bordero-checklist" aria-label="Checklist de conferência do borderô">
    <div class="record-head"><div class="who">
      <strong>Checklist de conferência antes de gerar/enviar</strong>
      <small>Vendas aprovadas, assembleia confirmada, código, carta, percentual, bruta, imposto do CNPJ (padrão 6%), líquida, semana, duplicidades e comissão sem valor. Borderô errado atrasa o pagamento do representante e dos funcionários.</small></div>
      ${seal ? `<span class="badge badge-ok">✓ Conferido pelo gestor · ${esc(seal.checkedByName)} · ${esc(fmtDateTime(seal.checkedAt))}</span>`
        : checklist.blockers.length
          ? `<span class="badge badge-bad">⛔ Bloqueado · ${plural(checklist.blockers.length, "item bloqueante", "itens bloqueantes")}</span>`
          : `<span class="badge badge-warn">Aguardando selo do gestor</span>`}
    </div>
    ${stale && !seal ? `<p class="small muted" style="margin:8px 0 0">⚠ O selo anterior (${esc(stale.checkedByName)} em ${esc(fmtDateTime(stale.checkedAt))}) caducou porque o borderô mudou. Confira e sele de novo.</p>` : ""}
    <ul class="checklist-items">
      ${checklist.items.map((item) => `<li class="${item.ok ? "ok" : item.blocking ? "block" : "warn"}">
        <span aria-hidden="true">${iconFor(item)}</span>
        <div><strong>${esc(item.label)}</strong><small>${esc(item.detail)}</small></div>
      </li>`).join("")}
    </ul>
    ${seal && seal.overrideReason ? `<p class="small muted" style="margin:8px 0 0"><strong>Liberado com motivo registrado:</strong> ${esc(seal.overrideReason)}</p>` : ""}
    ${!seal && checklist.blockers.length ? `<div class="field" style="margin-top:10px">
      <label for="bordero-override">Motivo da liberação (editável, fica registrado no selo)</label>
      <textarea id="bordero-override" rows="2" placeholder="Só libere se tiver certeza: ex.: comissão sem valor é de outra semana e não entra neste envio">${esc(S.borderoOverride || "")}</textarea>
      <p class="hint">Sem motivo, o selo não sai e PDF/CSV continuam bloqueados. Corrigir o item é o caminho preferido.</p></div>` : ""}
    <div class="record-actions">
      <button class="btn btn-gold btn-sm" data-action="bordero-check-confirm" ${!data.rows.length && !checklist.blockers.length ? "disabled" : ""}>
        ${seal ? "Conferir e selar de novo" : checklist.blockers.length ? "Liberar com motivo e selar" : "Conferir e selar borderô"}</button>
      <span class="small muted">${seal
        ? "Selo válido para esta fotografia do borderô. Se algo mudar, ele caduca sozinho."
        : "PDF e planilha só liberam depois do selo do gestor com data."}</span>
    </div>
  </div>`;
}
function viewBordero() {
  const d = D();
  ensureBorderoData();
  const data = S.borderoData, folha = S.folhaData;
  const loading = !data || borderoStale || S.borderoKey !== borderoQueryString()
    || (folhaSellerId() && S.folhaKey !== folhaQueryString())
    || !S.payrollData || S.payrollKey !== S.payrollMonth;
  const semValorAviso = data && data.semValorCount ? `<div class="alert-amber" role="alert">${icon("alerta")}
    <div><strong>${plural(data.semValorCount, "comissão sem grade ficou", "comissões sem grade ficaram")} fora do borderô</strong>
    <p>Cadastre a grade do código na aba Comissões e ela entra no próximo borderô: ${esc(data.semValor.map((r) => `${r.clientName} (${r.sellerName}${r.code ? ", Código " + r.code : ", sem código"})`).join("; "))}.</p></div></div>` : "";
  return `
  <h2 class="section-title" style="margin-top:2px">Borderô <span class="badge badge-royal">Só o gestor</span></h2>
  <p class="muted" style="margin:0 2px 16px">Borderô para a empresa pagar você como representante e folha de pagamento dos vendedores.
    Administrativo e vendedor não veem esta aba.</p>
  ${S.borderoError ? `<div class="alert-amber" role="alert">${icon("alerta")}
    <div><strong>Não consegui carregar o borderô</strong><p>${esc(S.borderoError)}</p>
    <button class="btn btn-gold btn-sm" style="margin-top:10px" data-action="bordero-retry">Tentar de novo</button></div></div>` : ""}
  ${commissionSimulationHtml()}
  <section class="card bordero-card" aria-label="Borderô da empresa">
    <h3>Borderô da empresa</h3>
    <p class="hint">Lançamento automático: aprovou no administrativo com o código, a comissão já entra no borderô da semana como prevista. Pronta para enviar só depois da assembleia confirmada. Promove paga semanalmente: borderô por semana (segunda a domingo), com opção de mês ou todos os períodos. Totais são do período selecionado, com <strong>comissão bruta, desconto do imposto do CNPJ (padrão 6%, editável) e líquida a receber</strong> — é a líquida que a empresa paga ao representante.</p>
    <div class="toolbar commission-filters" aria-label="Filtros do borderô">
      <select class="select-pill" id="bor-period-scope" aria-label="Filtrar borderô por período">
        <option value="semana" ${S.borPeriod === "semana" ? "selected" : ""}>Semana</option>
        <option value="mes" ${S.borPeriod === "mes" ? "selected" : ""}>${esc(monthLabel(S.month))}</option>
        <option value="todos" ${S.borPeriod === "todos" ? "selected" : ""}>Todos os períodos</option>
      </select>
      ${S.borPeriod === "semana" ? `<input class="select-pill" type="date" id="bor-week" value="${esc(S.borWeek)}" aria-label="Semana do borderô">` : ""}
      ${d.sellers.length ? `<select class="select-pill" id="bor-seller" aria-label="Filtrar borderô por vendedor">${sellerOptions(S.borSeller, "Todos os vendedores")}</select>` : ""}
      ${d.teams.length ? `<select class="select-pill" id="bor-team" aria-label="Filtrar borderô por equipe">
        <option value="">Todas as equipes</option>
        ${d.teams.map((t) => `<option value="${esc(t.id)}" ${t.id === S.borTeam ? "selected" : ""}>${esc(t.name)}</option>`).join("")}</select>` : ""}
      ${(d.administradoras || []).length ? `<select class="select-pill" id="bor-adm" aria-label="Filtrar borderô por administradora">
        <option value="">Todas as administradoras</option>
        ${d.administradoras.map((a) => `<option value="${esc(a.id)}" ${a.id === S.borAdm ? "selected" : ""}>${esc(a.name)}</option>`).join("")}</select>` : ""}
      <select class="select-pill" id="bor-code" aria-label="Filtrar borderô por código">${optionsHtml(SALE_CODES, S.borCode, "Todos os códigos")}</select>
      <select class="select-pill" id="bor-status" aria-label="Filtrar borderô por situação">
        <option value="">Todas as situações</option>
        ${Object.entries(COMMISSION_STATUS).filter(([v]) => v !== "cancelada").map(([v, [label]]) =>
          `<option value="${v}" ${v === S.borStatus ? "selected" : ""}>${esc(label)}</option>`).join("")}
      </select>
    </div>
    ${semValorAviso}
    ${loading ? `<p class="muted">Carregando o borderô…</p>` : borderoChecklistHtml(data)}
    ${loading ? "" : data && data.rows.length ? `
      <div class="bordero-totals">
        <div><span>Cartas vendidas</span><strong>${fmtMoney(data.totals.cardTotal)}</strong></div>
        <div><span>Comissão bruta do período</span><strong>${fmtMoney(data.totals.grossAmount != null ? data.totals.grossAmount : data.totals.amount)}</strong></div>
        <div><span>Imposto do CNPJ</span><strong>−${fmtMoney(data.totals.taxAmount || 0)}</strong></div>
        <div><span>Líquida a receber</span><strong>${fmtMoney(data.totals.netAmount || 0)}</strong></div>
        <div><span>Previstas líquidas</span><strong>${fmtMoney(data.totals.previstasNet || 0)}</strong></div>
        <div><span>Recebidas líquidas</span><strong>${fmtMoney(data.totals.recebidasNet || 0)}</strong></div>
        <div><span>Parte dos vendedores (referência)</span><strong>${fmtMoney(data.totals.sellerAmount)}</strong></div>
        <div><span>Parcelas · vendas</span><strong>${fmtNum(data.totals.count)} · ${fmtNum(data.totals.sales)}</strong></div>
        <div><span>⏳ Aguardando assembleia · líquida prevista</span><strong>${fmtNum(data.totals.aguardandoAssembleiaCount || 0)} · ${fmtMoney(data.totals.aguardandoAssembleiaNet || 0)}</strong></div>
        <div><span>✓ Prontas p/ enviar · líquida</span><strong>${fmtNum(data.totals.prontosCount || 0)} · ${fmtMoney(data.totals.prontosNet || 0)}</strong></div>
      </div>
      <div class="bordero-groups">${data.groups.map((g) => `
        <div class="bordero-group"><strong>${esc(g.sellerName)}</strong>
          <span>${plural(g.rows.length, "parcela", "parcelas")} · ${plural(g.sales, "venda", "vendas")} · cartas ${fmtMoney(g.cardTotal)} · previstas líquidas ${fmtMoney(g.previstasNet || 0)} · recebidas líquidas ${fmtMoney(g.recebidasNet || 0)} · bruta ${fmtMoney(g.grossAmount != null ? g.grossAmount : g.amount)} − imposto ${fmtMoney(g.taxAmount || 0)} = líquida <strong>${fmtMoney(g.netAmount || 0)}</strong></span></div>`).join("")}
      </div>` : `<p class="muted">Nenhuma comissão com valor neste filtro. Aprove uma venda no administrativo selecionando o código: ela lança automática aqui no borderô da semana.</p>`}
    <div class="record-actions">
      <button class="btn btn-gold btn-sm" data-action="bordero-print" ${loading || !data || !data.rows.length || !data.seal ? "disabled" : ""}>Imprimir / PDF do borderô</button>
      <button class="btn btn-ghost btn-sm" data-action="bordero-csv" ${loading || !data || !data.rows.length || !data.seal ? "disabled" : ""}>Baixar planilha CSV</button>
    </div>
  </section>
  ${monthlyPayrollHtml()}
  <section class="card bordero-card" aria-label="Folha de pagamento por vendedor">
    <h3>Folha de pagamento por vendedor</h3>
    <p class="hint">A meta de premiação é mensal: batendo a meta do mês, o vendedor ganha o percentual cadastrado sobre todo o vendido no mês (total = salário mínimo + premiação, a diferença); abaixo dela, só o salário mínimo. As parcelas de comissão seguem o período selecionado (semana na Promove) e ficam como referência do que a empresa recebeu.</p>
    <div class="toolbar commission-filters" aria-label="Folha: vendedor e período">
      ${d.sellers.length ? `<select class="select-pill" id="pay-seller" aria-label="Vendedor da folha">${sellerOptions(folhaSellerId(), "Selecione o vendedor")}</select>` : ""}
      <select class="select-pill" id="pay-period-scope" aria-label="Período da folha">
        <option value="semana" ${S.payPeriod === "semana" ? "selected" : ""}>Semana</option>
        <option value="mes" ${S.payPeriod === "mes" ? "selected" : ""}>${esc(monthLabel(S.month))}</option>
        <option value="todos" ${S.payPeriod === "todos" ? "selected" : ""}>Todos os períodos</option>
      </select>
      ${S.payPeriod === "semana" ? `<input class="select-pill" type="date" id="pay-week" value="${esc(S.payWeek)}" aria-label="Semana da folha">` : ""}
    </div>
    ${loading ? `<p class="muted">Carregando a folha…</p>` : folha ? `
      ${folha.semValorCount ? `<div class="alert-amber" role="alert">${icon("alerta")}
        <div><strong>${plural(folha.semValorCount, "comissão sem grade", "comissões sem grade")} fora da folha</strong>
        <p>Cadastre a grade do código na aba Comissões para ela entrar no pagamento.</p></div></div>` : ""}
      ${(folha.awards || []).map((a) => `<div class="alert-amber" role="status" style="margin-bottom:12px"><div>
        <strong>${esc(a.administradoraName)} · vendido em ${esc(monthLabel(a.awardMonth || folha.awardMonth || S.month))}: ${fmtMoney(a.sold)}</strong>
        <p>${a.minSold == null ? "Sem meta de premiação cadastrada."
          : a.hitGoal ? (a.awardTotalAmount == null
            ? `Meta mensal de ${fmtMoney(a.minSold)} batida. Cadastre o percentual de premiação na aba Comissões.`
            : `Meta mensal de ${fmtMoney(a.minSold)} batida. ${fmtPercent(a.awardPercent || 0)} sobre ${fmtMoney(a.sold)} vendido no mês = ${fmtMoney(a.awardTotalAmount)} no total = salário mínimo ${fmtMoney(a.salaryComponent || 0)} + premiação ${fmtMoney(a.bonusAmount || 0)} (diferença, sem somar o total com o salário de novo).`)
          : `Meta mensal de ${fmtMoney(a.minSold)} não batida — faltam ${fmtMoney(a.missingToGoal)}. Recebe só o salário mínimo: ${a.minimumWage == null ? "cadastre o valor" : fmtMoney(a.minimumWage)}.`}
        <strong>A pagar ao vendedor: ${a.remunerationAmount == null ? "—" : fmtMoney(a.remunerationAmount)}</strong></p></div></div>`).join("")}
      ${folha.linearBonus ? `<div class="alert-amber" role="status" style="margin-bottom:12px"><div>
        <strong>Gratificação linear: ${fmtMoney(folha.linearBonus.amount)}</strong>
        <p>${folha.linearBonus.eligible
          ? `${fmtPercent(folha.linearBonus.percent || 0)} sobre ${fmtMoney(folha.linearBonus.sold)} vendido nas administradoras lineares (sem adesão), somada à premiação por ter batido a meta mensal da Promove.`
          : `Sem gratificação linear: só entra batendo a meta mensal principal da Promove. Vendido nas lineares no mês da meta: ${fmtMoney(folha.linearBonus.sold)}.`}</p></div></div>` : ""}
      <div class="bordero-totals">
        <div><span>A pagar ao vendedor (salário mínimo + premiação + gratificação linear)</span><strong>${fmtMoney(folha.totals.remuneration || 0)}</strong></div>
        <div><span>Parcelas recebidas (referência do vendedor)</span><strong>${fmtMoney(folha.totals.aPagar)}</strong></div>
        <div><span>Líquida recebida em caixa</span><strong>${fmtMoney(folha.totals.aPagarNet || 0)}</strong></div>
        <div><span>Já pago no período</span><strong>${fmtMoney(folha.totals.pagas)}</strong></div>
        <div><span>Ainda a receber · líquida prevista</span><strong>${fmtMoney(folha.totals.aReceberNet || 0)}</strong></div>
        <div><span>Repasse</span><strong>${fmtPercent(folha.seller.sharePercent)}</strong></div>
      </div>
      ${folha.aPagar.length ? `<div class="folha-rows">${folha.aPagar.map((r) => `
        <div class="folha-row"><div class="who"><strong>${esc(r.clientName)}${r.isAdjustment ? " · ajuste de diferença" : ""}</strong>
          <small>${esc(grupoCota(r))}${r.code ? " · Código " + r.code : ""} · ${r.installment}ª de ${r.installmentCount} · prevista ${esc(rowDueLabel(r))} · carta ${fmtMoney(r.cardTotal)} · ${fmtPercent(r.percent)} · bruta ${fmtMoney(grossOf(r))} − imposto ${fmtMoney(taxOf(r))} = líquida ${fmtMoney(netOf(r))}</small></div>
          <strong>${fmtMoney(r.sellerAmount)}</strong>
          <button class="btn btn-ghost btn-sm" data-action="commission-adjust" data-id="${esc(r.commissionId)}">Ajustar valor</button></div>`).join("")}
      </div>` : `<p class="muted">Nada a pagar para ${esc(folha.seller.name)} neste período${folha.pagas.length ? " — o recibo abaixo reimprime as comissões já pagas" : ""}.</p>`}
      <div class="record-actions">
        <button class="btn btn-gold btn-sm" data-action="folha-print" ${loading || (!folha.aPagar.length && !folha.pagas.length) ? "disabled" : ""}>Imprimir / PDF do recibo</button>
        <button class="btn btn-royal btn-sm" data-action="folha-pay-all" ${loading || !folha.aPagar.length ? "disabled" : ""}>Marcar todas como pagas</button>
      </div>` : `<p class="muted">Cadastre um vendedor na aba Equipe para montar a folha.</p>`}
  </section>
  ${repasseHtml()}`;
}

/* ============================================================
   ATIVIDADES DO LEAD — histórico dentro do cartão do lead
   (a aba Dia a dia saiu em 2026-12-12; os dados continuam os
   mesmos e alimentam os rankings de agendamentos/visitas)
   ============================================================ */
const ACTIVITY_ICONS = { ligacao: "telefone", whatsapp: "whatsapp", reuniao: "reuniao", visita: "visita" };
function leadActivities(leadId) {
  return (D().activities || []).filter((a) => a.leadId === leadId)
    .slice().sort((a, b) => String(b.date || b.createdAt).localeCompare(String(a.date || a.createdAt)));
}
function activityCardHtml(a) {
  return `<article class="record"><div class="record-head">
    <span class="recent-dot">${icon(ACTIVITY_ICONS[a.type] || "telefone")}</span>
    <div class="who"><strong>${esc(ACTIVITY_TYPES[a.type] || a.type)}</strong>
    <small>${fmtDate(a.date)} · ${esc(sellerName(a.sellerId))}</small></div></div>
    ${a.description ? `<p class="small" style="margin:11px 0 0">${esc(a.description)}</p>` : ""}
    <div class="record-actions"><span class="spacer"></span>
      ${isGestor() || (S.user.sellerId && a.sellerId === S.user.sellerId) ? `<button class="btn btn-ghost btn-sm" data-activity-edit="${esc(a.id)}">Editar</button>` : ""}
      ${isGestor() ? `<button class="btn btn-danger btn-sm" data-activity-delete="${esc(a.id)}">Excluir</button>` : ""}
    </div></article>`;
}
function leadActivitiesModal(leadId) {
  const lead = leadById(leadId);
  if (!lead) return;
  const acts = leadActivities(leadId);
  const today = todaySP();
  const yesterday = new Date(Date.parse(today + "T12:00:00Z") - 86400000).toISOString().slice(0, 10);
  const dayLabel = (iso) => iso === today ? "Hoje · " + fmtDate(iso)
    : iso === yesterday ? "Ontem · " + fmtDate(iso) : fmtDate(iso);
  const groups = [];
  for (const a of acts) {
    const day = String(a.date || a.createdAt || "").slice(0, 10);
    const last = groups[groups.length - 1];
    if (last && last.day === day) last.items.push(a);
    else groups.push({ day, items: [a] });
  }
  const byType = {};
  acts.forEach((a) => { byType[a.type] = (byType[a.type] || 0) + 1; });
  const root = openModal("Atividades de " + lead.name,
    "Histórico de ligações, WhatsApp, reuniões e visitas deste cliente. Reuniões e visitas alimentam os rankings de agendamentos e visitas da Gamificação.",
    `<div class="toolbar"><p class="muted" style="margin:0;flex:1 1 260px">${plural(acts.length, "atividade registrada", "atividades registradas")} neste lead.</p>
      ${canWrite() ? `<button class="btn btn-gold" data-activity-new>Registrar atividade</button>` : ""}</div>
    ${acts.length ? `<div class="toolbar" aria-label="Resumo das atividades">
        ${Object.entries(ACTIVITY_TYPES).filter(([type]) => byType[type]).map(([type, label]) =>
          `<span class="badge badge-gray">${icon(ACTIVITY_ICONS[type])} ${esc(label)}: ${fmtNum(byType[type])}</span>`).join("")}
      </div>
      ${groups.map((g) => `<h3 class="section-title" style="font-size:16px;margin-top:18px">${esc(dayLabel(g.day))} <span class="badge badge-gray">${plural(g.items.length, "atividade", "atividades")}</span></h3>
        <div class="grid grid-2">${g.items.map(activityCardHtml).join("")}</div>`).join("")}`
      : emptyState("Nenhuma atividade neste lead ainda",
          canWrite() ? "Registre a primeira ligação, conversa no WhatsApp, reunião ou visita com este cliente."
            : "Ainda não há atividades registradas neste lead. O administrativo acompanha o histórico por aqui, em leitura; quem registra são os vendedores e o gestor.",
          "atividades", canWrite() ? `<button class="btn btn-gold btn-sm" data-activity-new>+ Registrar atividade</button>` : "")}
    <div class="modal-actions"><button type="button" class="btn btn-ghost" data-activities-close>Fechar</button></div>`,
    { wide: true });
  /* Modal fica fora do #app: os botões são ligados aqui dentro. */
  $$("[data-activity-new]", root).forEach((btn) =>
    btn.addEventListener("click", () => activityFormModal(null, leadId)));
  $$("[data-activity-edit]", root).forEach((btn) =>
    btn.addEventListener("click", () =>
      activityFormModal((D().activities || []).find((a) => a.id === btn.dataset.activityEdit))));
  $$("[data-activity-delete]", root).forEach((btn) =>
    btn.addEventListener("click", () =>
      confirmModal("Excluir atividade", "Excluir este registro de atividade do histórico do lead?",
        "Excluir", async () => { await del("/api/activities/" + btn.dataset.activityDelete); toast("Atividade excluída."); },
        { destructive: true })));
  $("[data-activities-close]", root).addEventListener("click", requestCloseModal);
}
function activityFormModal(activity, presetLeadId) {
  const a = activity || {};
  const leadId = a.leadId || presetLeadId || "";
  const lead = leadId ? leadById(leadId) : null;
  const leadOpts = `<option value="">Sem lead vinculado</option>` + (D().leads || []).map((l) =>
    `<option value="${esc(l.id)}" ${l.id === leadId ? "selected" : ""}>${esc(l.name)}</option>`).join("");
  const root = openModal(activity ? "Editar atividade" : "Registrar atividade",
    lead ? "Atividade de " + lead.name + ": ligação, WhatsApp, reunião ou visita." : "",
    `<form id="activity-form" novalidate><div class="form-grid">
      ${field("Tipo", selectIn("af-type", optionsHtml(ACTIVITY_TYPES, a.type || "ligacao")), { id: "af-type" })}
      ${field("Data", dateIn("af-date", a.date || todaySP()), { id: "af-date" })}
      ${field("Vendedor", selectIn("af-seller", sellerOptions(a.sellerId || (lead && lead.sellerId) || S.user.sellerId || "", "Selecione o vendedor", true)), { id: "af-seller" })}
      ${field("Lead vinculado", selectIn("af-lead", leadOpts), { id: "af-lead" })}
      ${field("Descrição", `<textarea id="af-desc" placeholder="O que foi conversado, próximo passo…">${esc(a.description || "")}</textarea>`, { id: "af-desc", full: true, required: true })}
    </div><div id="form-error" style="margin-top:16px"></div>
    <div class="modal-actions"><button type="button" class="btn btn-ghost" data-cancel>Cancelar</button>
    <button type="submit" class="btn btn-gold">${activity ? "Salvar alterações" : "Registrar"}</button></div></form>`);
  $("[data-cancel]", root).addEventListener("click", requestCloseModal);
  wireForm("activity-form", (form) => ({
    type: val(form, "af-type"), date: val(form, "af-date"),
    sellerId: val(form, "af-seller") || null, leadId: val(form, "af-lead") || null,
    description: val(form, "af-desc")
  }), (data) => activity ? put("/api/activities/" + activity.id, data) : post("/api/activities", data),
  activity ? "Atividade atualizada." : "Atividade registrada. Constância vence!");
}

/* ============================================================
   EQUIPE — vendedores, equipes, acessos, meta, administradoras
   ============================================================ */
function viewEquipe() {
  const d = D();
  const rankBySeller = {};
  (d.ranking || []).forEach((r) => { rankBySeller[r.sellerId] = r; });
  return `
  <nav class="toolbar" aria-label="Seções da Equipe" style="margin-bottom:12px">
    <a class="btn btn-ghost btn-sm" href="#equipe-vendedores">Vendedores</a>
    <a class="btn btn-ghost btn-sm" href="#equipe-equipes">Equipes</a>
    ${isGestor() ? `<a class="btn btn-ghost btn-sm" href="#equipe-acessos">Acessos ao CRM</a>` : ""}
    <a class="btn btn-ghost btn-sm" href="#equipe-administradoras">Administradoras de consórcio</a>
  </nav>
  ${isGestor() ? `<div class="toolbar">
      <button class="btn btn-gold" data-action="new-seller">+ Novo vendedor</button>
      <button class="btn btn-royal" data-action="new-team">+ Nova equipe</button>
      <button class="btn btn-ghost" data-action="new-user">+ Novo acesso ao CRM</button>
      <span class="spacer"></span>
      <button class="btn btn-ghost btn-sm" data-action="download-backup" title="Baixar uma cópia de segurança dos dados do CRM (só o gestor)">Baixar backup</button>
      <span class="badge badge-dark">Meta da empresa: ${fmtMoney(d.settings.companyGoal)}</span>
      <button class="btn btn-ghost btn-sm" data-action="edit-goal">Editar meta</button>
    </div>` : `<p class="muted" style="margin:0 0 16px">${isAdmin()
      ? "Você vê a equipe completa. Cadastros de vendedores, equipes e acessos são do gestor."
      : "Sua equipe e suas metas. Você pode trocar a sua própria foto."} Meta da empresa: <strong>${fmtMoney(d.settings.companyGoal)}</strong>.</p>`}

  <h2 class="section-title" id="equipe-vendedores" style="scroll-margin-top:16px">Vendedores <span class="badge badge-royal">${fmtNum(d.sellers.length)}</span></h2>
  ${d.sellers.length ? `<div class="grid grid-3">${d.sellers.map((s) => {
      const team = s.teamId ? teamById(s.teamId) : null;
      const r = rankBySeller[s.id];
      const mine = S.user.sellerId && S.user.sellerId === s.id;
      const sellerLeads = (d.leads || []).filter((l) => l.sellerId === s.id).length;
      const sellerSales = (d.sales || []).filter((x) => x.sellerId === s.id && !x.isTest).length;
      return `<article class="record"><div class="record-head">${avatarHtml(s, "lg")}
        <div class="who">${isGestor()
          ? `<button type="button" class="seller-name-link" data-action="seller-profile" data-id="${esc(s.id)}" title="Ver perfil e leads de ${esc(s.name)}"><strong>${esc(s.name)}</strong></button>`
          : `<strong>${esc(s.name)}</strong>`}
        <small>${esc(s.email || "")}${s.phone ? " · " + esc(maskPhone(s.phone)) : ""}</small></div></div>
        <div class="record-meta">
          ${team ? `<span class="badge badge-royal">${esc(team.name)}</span>` : `<span class="badge badge-gray">Sem equipe</span>`}
          ${r ? levelBadge(r.level) : ""}
          ${s.active === false ? `<span class="badge badge-bad">Desligado${s.deactivatedAt ? " em " + fmtDate(String(s.deactivatedAt).slice(0, 10)) : ""}</span>` : ""}
          ${isGestor() ? `<span class="badge badge-gray">${plural(sellerLeads, "lead salvo", "leads salvos")} · ${plural(sellerSales, "venda", "vendas")}</span>` : ""}
        </div>
        <dl class="kv"><div><dt>Meta do mês</dt><dd>${fmtMoney(s.goal)}</dd></div>
        <div><dt>Aprovado no mês</dt><dd>${r ? fmtMoney(r.total) + " (" + fmtPct(r.goalPct) + ")" : fmtMoney(0)}</dd></div></dl>
        ${r ? `<div class="progress" role="progressbar" aria-valuenow="${Math.round(pct(r.goalPct))}" aria-valuemin="0" aria-valuemax="100" aria-label="Meta de ${esc(s.name)}: ${fmtPct(r.goalPct)} de ${fmtMoney(s.goal)}"><div style="width:${pct(r.goalPct)}%"></div></div>` : ""}
        <div class="record-actions"><span class="spacer"></span>
          ${isGestor() ? `<button class="btn btn-royal btn-sm" data-action="seller-profile" data-id="${esc(s.id)}">Ver leads</button>
                          <button class="btn btn-ghost btn-sm" data-action="edit-seller" data-id="${esc(s.id)}">Editar</button>
                          ${s.active === false ? "" : `<button class="btn btn-danger btn-sm" data-action="deactivate-seller" data-id="${esc(s.id)}">Desligar</button>`}`
            : mine ? `<button class="btn btn-ghost btn-sm" data-action="my-photo" data-id="${esc(s.id)}">Trocar minha foto</button>` : ""}
        </div></article>`;
    }).join("")}</div>`
    : emptyState("Nenhum vendedor cadastrado ainda", isGestor() ? "Clique em “+ Novo vendedor” para montar o time. Depois crie o acesso de cada um em “+ Novo acesso ao CRM”." : "O gestor ainda não cadastrou os vendedores.", "equipe", isGestor() ? `<button class="btn btn-gold btn-sm" data-action="new-seller">+ Novo vendedor</button>` : "")}

  <h2 class="section-title" id="equipe-equipes" style="scroll-margin-top:16px">Equipes <span class="badge badge-royal">${fmtNum(d.teams.length)}</span></h2>
  ${d.teams.length ? `<div class="grid grid-3">${d.teams.map((t) => {
      const members = d.sellers.filter((s) => s.teamId === t.id);
      const tr = (d.teamRanking || []).find((x) => x.teamId === t.id);
      return `<article class="record"><div class="record-head">${avatarHtml(t, "lg")}
        <div class="who"><strong>${esc(t.name)}</strong>
        <small>${plural(members.length, "vendedor", "vendedores")}${members.length ? ": " + esc(members.map((m) => m.name.split(" ")[0]).join(", ")) : ""}</small></div></div>
        <dl class="kv"><div><dt>Meta da equipe</dt><dd>${t.goal ? fmtMoney(t.goal) : "Soma das metas dos vendedores"}</dd></div>
        <div><dt>Aprovado no mês</dt><dd>${tr ? fmtMoney(tr.total) + " (" + fmtPct(tr.goalPct) + ")" : fmtMoney(0)}</dd></div></dl>
        ${tr ? `<div class="progress royal" role="progressbar" aria-valuenow="${Math.round(pct(tr.goalPct))}" aria-valuemin="0" aria-valuemax="100" aria-label="Meta da equipe ${esc(t.name)}: ${fmtPct(tr.goalPct)} de ${fmtMoney(tr.goal)}"><div style="width:${pct(tr.goalPct)}%"></div></div>` : ""}
        <div class="record-actions"><span class="spacer"></span>
          ${isGestor() ? `<button class="btn btn-ghost btn-sm" data-action="edit-team" data-id="${esc(t.id)}">Editar</button>
                          <button class="btn btn-danger btn-sm" data-action="delete-team" data-id="${esc(t.id)}">Excluir</button>` : ""}
        </div></article>`;
    }).join("")}</div>`
    : emptyState("Nenhuma equipe criada ainda", isGestor() ? "Crie equipes com logo e meta própria para a disputa do Ranking das Equipes." : "O gestor ainda não criou equipes.", "equipe", isGestor() ? `<button class="btn btn-royal btn-sm" data-action="new-team">+ Nova equipe</button>` : "")}

  ${isGestor() ? `<h2 class="section-title" id="equipe-acessos" style="scroll-margin-top:16px">Acessos ao CRM <span class="badge badge-royal">${fmtNum((d.users || []).length)}</span></h2>
  <p class="muted small" style="margin:-4px 0 12px 18px">Gestores veem tudo; o administrativo confere as vendas; cada vendedor vê os próprios leads e vendas — e o ranking completo, porque é competição.</p>
  ${(d.users || []).length ? `<div class="grid grid-3">${d.users.map((u) => `
    <article class="record"><div class="record-head">${avatarHtml({ name: u.name, photo: userPhoto(u) }, "md")}
      <div class="who"><strong>${esc(u.name)}</strong><small>${esc(u.email)}</small></div>
      <span class="badge ${u.role === "gestor" ? "badge-gold" : u.role === "administrativo" ? "badge-dark" : "badge-royal"}">${esc(ROLES[u.role] || u.role)}</span></div>
      <div class="record-meta">
        ${u.sellerId ? `<span class="badge badge-gray">Vendedor: ${esc(sellerName(u.sellerId))}</span>` : ""}
        ${u.active === false ? `<span class="badge badge-bad">Acesso desativado</span>` : `<span class="badge badge-ok">Ativo</span>`}
      </div>
      <div class="record-actions"><span class="spacer"></span>
        <button class="btn btn-ghost btn-sm" data-action="edit-user" data-id="${esc(u.id)}">Editar acesso</button>
      </div></article>`).join("")}</div>` : ""}` : ""}

  <h2 class="section-title" id="equipe-administradoras" style="scroll-margin-top:16px">Administradoras de consórcio <span class="badge badge-royal">${fmtNum((d.administradoras || []).length)}</span></h2>
  ${(d.administradoras || []).length ? `<div class="grid grid-3">${d.administradoras.map((a) => `
    <article class="record"><div class="record-head">${avatarHtml({ name: a.name }, "md")}
      <div class="who"><strong>${esc(a.name)}</strong><small>Administradora de consórcio${a.linear ? " · linear (sem adesão)" : ""}</small></div>
      ${a.awardPrimary ? `<span class="badge badge-gold">Principal da premiação</span>` : ""}</div>
      ${isGestor() ? `<div class="record-actions"><span class="spacer"></span>
        <button class="btn btn-ghost btn-sm" data-action="edit-adm" data-id="${esc(a.id)}">Editar</button>
        <button class="btn btn-danger btn-sm" data-action="delete-adm" data-id="${esc(a.id)}">Excluir</button>
      </div>` : ""}
    </article>`).join("")}</div>
    ${isGestor() ? `<div class="toolbar" style="margin-top:16px"><button class="btn btn-gold btn-sm" data-action="new-adm">+ Nova administradora</button></div>` : ""}`
    : emptyState("Nenhuma administradora", "Cadastre as administradoras com as quais a SS Capital Prime trabalha.", "administrativo", isGestor() ? `<button class="btn btn-gold btn-sm" data-action="new-adm">+ Nova administradora</button>` : "")}`;
}
function photoFieldHtml(id, current, label) {
  return `<div class="field full"><label for="${id}">${esc(label)}</label>
    <div class="photo-pick"><span id="${id}-preview">${avatarHtml({ name: "Foto", photo: current }, "lg")}</span>
    <input id="${id}" type="file" accept="image/jpeg,image/png,image/webp">
    <span class="help">JPG, PNG ou WebP. A imagem é reduzida no navegador antes de salvar. Sem foto, aparecem as iniciais.</span></div></div>`;
}
function wirePhoto(root, id, holder) {
  const input = $("#" + id, root);
  if (!input) return;
  let photoSeq = 0;
  input.addEventListener("change", () => {
    const seq = ++photoSeq;
    const generation = sessionGeneration;
    const userId = S.user ? S.user.id : null;
    /* Callback confere elemento conectado/identidade e usuário
       capturado: foto não cai em outro formulário (modal trocou)
       nem na conta de quem entrou depois; preview que sumiu não
       gera exceção. Só a escolha mais recente vale. */
    const stillMine = () => seq === photoSeq
      && generation === sessionGeneration
      && S.user && S.user.id === userId
      && input.isConnected && $("#" + id, root) === input;
    readPhotoFile(input.files[0], (dataUrl) => {
      if (!dataUrl || !stillMine()) return;
      const preview = $("#" + id + "-preview", root);
      if (!preview || !preview.isConnected) return;
      holder.photo = dataUrl;
      preview.innerHTML = avatarHtml({ name: "Foto", photo: dataUrl }, "lg");
    }, stillMine);
  });
}
function sellerFormModal(seller) {
  const s = seller || {};
  const holder = { photo: s.photo || null };
  const teamOpts = `<option value="">Sem equipe</option>` + D().teams.map((t) =>
    `<option value="${esc(t.id)}" ${t.id === s.teamId ? "selected" : ""}>${esc(t.name)}</option>`).join("");
  const root = openModal(seller ? "Editar vendedor" : "Novo vendedor", "",
    `<form id="seller-form" novalidate><div class="form-grid">
      ${field("Nome completo", textIn("sf2-name", s.name, "Nome do vendedor"), { id: "sf2-name", required: true })}
      ${field("E-mail", `<input id="sf2-email" type="email" value="${esc(s.email || "")}" placeholder="vendedor@email.com">`, { id: "sf2-email" })}
      ${field("Telefone / WhatsApp", `<input id="sf2-phone" data-mask="phone" value="${esc(maskPhone(s.phone))}" placeholder="(94) 99999-9999">`, { id: "sf2-phone" })}
      ${field("Equipe", selectIn("sf2-team", teamOpts), { id: "sf2-team" })}
      ${field("Meta do mês (R$)", moneyIn("sf2-goal", s.goal), { id: "sf2-goal", money: true, help: "Ex.: 500.000,00 para o nível Prata." })}
      ${field("Situação", selectIn("sf2-active", optionsHtml({ sim: "Ativo", nao: "Desligado" }, s.active === false ? "nao" : "sim")), { id: "sf2-active", help: "Desligar não apaga nada: perfil, leads, vendas e histórico ficam salvos para recapitulação e redistribuição. Só o login é desativado." })}
      ${photoFieldHtml("sf2-photo", s.photo, "Foto do vendedor")}
    </div><div id="form-error" style="margin-top:16px"></div>
    <div class="modal-actions"><button type="button" class="btn btn-ghost" data-cancel>Cancelar</button>
    <button type="submit" class="btn btn-gold">${seller ? "Salvar alterações" : "Cadastrar vendedor"}</button></div></form>`);
  wirePhoto(root, "sf2-photo", holder);
  $("[data-cancel]", root).addEventListener("click", requestCloseModal);
  wireForm("seller-form", (form) => ({
    name: val(form, "sf2-name"), email: val(form, "sf2-email"), phone: onlyDigits(val(form, "sf2-phone")),
    teamId: val(form, "sf2-team") || null, goal: moneyVal(form, "sf2-goal"),
    active: val(form, "sf2-active") === "sim", photo: holder.photo
  }), (data) => seller ? put("/api/sellers/" + seller.id, data) : post("/api/sellers", data),
  seller ? "Vendedor atualizado." : "Vendedor cadastrado. Bem-vindo ao time!");
}
/* Perfil do vendedor (só gestor): clicar no nome abre todos os leads
   dele — inclusive desligado, p/ recapitulação futura — e permite
   redistribuir em lote p/ um vendedor ativo, com registro de origem.
   Vendas/comissões históricas ficam no vendedor original. */
function sellerProfileModal(seller) {
  if (!seller || !isGestor()) return;
  const d = D();
  const leads = (d.leads || []).filter((l) => l.sellerId === seller.id);
  const sales = (d.sales || []).filter((x) => x.sellerId === seller.id && !x.isTest);
  const approvedTotal = sales.filter((x) => x.status === "aprovada")
    .reduce((t, x) => t + (Number(x.value) || 0), 0);
  const targets = (d.sellers || []).filter((x) => x.id !== seller.id && x.active !== false);
  const leadRows = leads.length ? leads.map((l) => {
    const hist = Array.isArray(l.sellerHistory) ? l.sellerHistory : [];
    const last = hist[hist.length - 1];
    return `<label class="folha-row" style="cursor:pointer">
      <input type="checkbox" data-redistribute-lead value="${esc(l.id)}" checked
        aria-label="Selecionar lead ${esc(l.name)} para redistribuir">
      <span class="who"><strong>${esc(l.name)}</strong>
        <small>${esc(STAGES[l.stage] || l.stage)} · ${esc(SEGMENTS[l.segment] || l.segment || "")}${l.credit ? " · crédito " + fmtMoney(l.credit) : ""}${l.nextContact ? " · retorno " + fmtDate(l.nextContact) : ""}${last ? " · veio de " + esc(last.fromSellerName || "") : ""}</small></span>
      <span class="badge badge-gray">${esc(maskPhone(l.phone) || "sem telefone")}</span></label>`;
  }).join("") : `<p class="muted">Nenhum lead com este vendedor no momento. Os leads que ele já teve e foram redistribuídos guardam o registro de origem no cartão do lead.</p>`;
  const root = openModal(`Perfil de ${seller.name}`,
    seller.active === false
      ? `Desligado${seller.deactivatedAt ? " em " + fmtDate(String(seller.deactivatedAt).slice(0, 10)) : ""} — login desativado, mas perfil, leads, vendas e histórico continuam salvos aqui para recapitulação.`
      : "Todos os leads deste vendedor, para recapitulação ou redistribuição.",
    `<div class="bordero-totals">
       <div><span>Leads salvos</span><strong>${fmtNum(leads.length)}</strong></div>
       <div><span>Vendas registradas</span><strong>${fmtNum(sales.length)}</strong></div>
       <div><span>Aprovado (histórico)</span><strong>${fmtMoney(approvedTotal)}</strong></div>
       <div><span>Situação</span><strong>${seller.active === false ? "Desligado" : "Ativo"}</strong></div>
     </div>
     <h3 style="margin:16px 0 8px">Leads de ${esc(seller.name)}</h3>
     <div class="folha-rows">${leadRows}</div>
     ${leads.length ? `<div class="form-grid" style="margin-top:16px">
       ${field("Redistribuir leads selecionados para", selectIn("redistribute-to",
         `<option value="">Selecione o vendedor ativo</option>` + targets.map((t) =>
           `<option value="${esc(t.id)}">${esc(t.name)}</option>`).join("")),
         { id: "redistribute-to", help: "Só o gestor redistribui. Cada lead guarda o registro de origem (de quem veio, quem redistribuiu e quando). Vendas e comissões históricas ficam no vendedor original." })}
       ${field("Motivo (opcional)", textIn("redistribute-reason", "", "Ex.: desligamento do vendedor"), { id: "redistribute-reason" })}
     </div>
     <label class="small muted" style="display:flex;gap:8px;align-items:center;margin-top:10px">
       <input type="checkbox" id="redistribute-all" checked> Selecionar todos os leads</label>` : ""}
     <div id="form-error" style="margin-top:14px"></div>
     <div class="modal-actions">
       <button type="button" class="btn btn-ghost" data-close2>Fechar</button>
       ${leads.length ? `<button type="button" class="btn btn-gold" id="redistribute-go">Redistribuir leads selecionados</button>` : ""}
     </div>`, { wide: true });
  $("[data-close2]", root).addEventListener("click", requestCloseModal);
  const allBox = $("#redistribute-all", root);
  if (allBox) allBox.addEventListener("change", () => {
    $$("[data-redistribute-lead]", root).forEach((box) => { box.checked = allBox.checked; });
  });
  const go = $("#redistribute-go", root);
  if (go) go.addEventListener("click", async () => {
    const toSellerId = val(root, "redistribute-to");
    const leadIds = $$("[data-redistribute-lead]", root)
      .filter((box) => box.checked).map((box) => box.value);
    const errBox = $("#form-error", root);
    if (!toSellerId) { errBox.innerHTML = `<div class="alert-amber" role="alert"><div>Selecione o vendedor ativo que vai receber os leads.</div></div>`; return; }
    if (!leadIds.length) { errBox.innerHTML = `<div class="alert-amber" role="alert"><div>Selecione pelo menos um lead para redistribuir.</div></div>`; return; }
    go.disabled = true; go.textContent = "Redistribuindo…";
    try {
      const r = await post(`/api/sellers/${seller.id}/redistribute-leads`, {
        toSellerId, leadIds, reason: val(root, "redistribute-reason"),
      });
      closeModal();
      await refresh(true);
      toast(`${plural(r.moved, "lead redistribuído", "leads redistribuídos")} de ${r.fromSellerName} para ${r.toSellerName}, com registro de origem.`);
    } catch (err) {
      go.disabled = false; go.textContent = "Redistribuir leads selecionados";
      errBox.innerHTML = `<div class="alert-amber" role="alert"><div>${esc(userErrorMessage(err))}</div></div>`;
    }
  });
}
function myPhotoModal(seller) {
  const holder = { photo: seller.photo || null };
  const root = openModal("Minha foto", "Sua foto aparece no cadastro, no ranking e no cartaz Top 3 do Ciclo.",
    `<form id="photo-form"><div class="form-grid">${photoFieldHtml("mp-photo", seller.photo, "Foto")}</div>
    <div id="form-error" style="margin-top:14px"></div>
    <div class="modal-actions"><button type="button" class="btn btn-ghost" data-cancel>Cancelar</button>
    <button type="submit" class="btn btn-gold">Salvar foto</button></div></form>`);
  wirePhoto(root, "mp-photo", holder);
  $("[data-cancel]", root).addEventListener("click", requestCloseModal);
  wireForm("photo-form", () => ({ photo: holder.photo }),
    (data) => put("/api/sellers/" + seller.id, data), "Foto atualizada.");
}
function teamFormModal(team) {
  const t = team || {};
  const holder = { photo: t.logo || null };
  const root = openModal(team ? "Editar equipe" : "Nova equipe", "Logo e meta própria aparecem no Ranking das Equipes. Sem meta própria, vale a soma das metas dos vendedores.",
    `<form id="team-form" novalidate><div class="form-grid">
      ${field("Nome da equipe", textIn("tf-name", t.name, "Ex.: Equipe Águia"), { id: "tf-name", required: true })}
      ${field("Meta da equipe (R$)", moneyIn("tf-goal", t.goal), { id: "tf-goal", money: true })}
      ${photoFieldHtml("tf-logo", t.logo, "Logo / foto da equipe")}
    </div><div id="form-error" style="margin-top:16px"></div>
    <div class="modal-actions"><button type="button" class="btn btn-ghost" data-cancel>Cancelar</button>
    <button type="submit" class="btn btn-gold">${team ? "Salvar alterações" : "Criar equipe"}</button></div></form>`);
  wirePhoto(root, "tf-logo", holder);
  $("[data-cancel]", root).addEventListener("click", requestCloseModal);
  wireForm("team-form", (form) => ({ name: val(form, "tf-name"), goal: moneyVal(form, "tf-goal"), logo: holder.photo }),
    (data) => team ? put("/api/teams/" + team.id, data) : post("/api/teams", data),
    team ? "Equipe atualizada." : "Equipe criada. Que comece a disputa!");
}
function userFormModal(user) {
  const u = user || {};
  const hasSellers = D().sellers.length > 0;
  const noSellerHelp = user
    ? "Ainda não há vendedor cadastrado. Cadastre o vendedor na aba Equipe antes de salvar este acesso."
    : "Ainda não há vendedor cadastrado. Cadastre o vendedor na aba Equipe antes de criar o acesso dele.";
  const sellerHelp = (role) => role !== "vendedor"
    ? "Só é necessário para acesso de vendedor."
    : hasSellers
      ? "Obrigatório para acesso de vendedor: é assim que ele vê os próprios leads e vendas."
      : noSellerHelp;
  const initialRole = u.role || "vendedor";
  const root = openModal(user ? "Editar acesso" : "Novo acesso ao CRM",
    "Crie o login do administrativo, dos vendedores ou de outro gestor. A pessoa entra com e-mail e senha.",
    `<form id="user-form" novalidate><div class="form-grid">
      ${user ? "" : field("Nome completo", textIn("uf-name", "", "Nome da pessoa"), { id: "uf-name", required: true })}
      ${user ? "" : field("E-mail de acesso", `<input id="uf-email" type="email" placeholder="pessoa@email.com">`, { id: "uf-email", required: true })}
      ${field(user ? "Nova senha (deixe em branco para manter)" : "Senha inicial",
        `<input id="uf-pass" type="password" autocomplete="new-password" minlength="12" placeholder="••••••••••••">`,
        { id: "uf-pass", required: !user, help: user
          ? "Deixe em branco para manter a senha atual. Se for trocar: mínimo de 12 caracteres, de preferência uma frase-senha. Senhas comuns são recusadas."
          : "Mínimo de 12 caracteres, de preferência uma frase-senha fácil de lembrar e difícil de adivinhar. Senhas comuns são recusadas. A pessoa pode trocar depois em “Minha senha”." })}
      ${field("Tipo de acesso", selectIn("uf-role", optionsHtml(ROLES, initialRole)), { id: "uf-role" })}
      ${field("Vendedor vinculado",
        selectIn("uf-seller", sellerOptions(u.sellerId || "", hasSellers ? "Selecione o vendedor" : "Nenhum vendedor cadastrado ainda")),
        { id: "uf-seller", required: initialRole === "vendedor", help: sellerHelp(initialRole), helpId: "uf-seller-help" })}
      ${user ? field("Situação", selectIn("uf-active", optionsHtml({ sim: "Ativo", nao: "Desativado" }, u.active === false ? "nao" : "sim")), { id: "uf-active" }) : ""}
    </div><div id="form-error" style="margin-top:16px"></div>
    <div class="modal-actions"><button type="button" class="btn btn-ghost" data-cancel>Cancelar</button>
    <button type="submit" class="btn btn-gold">${user ? "Salvar acesso" : "Criar acesso"}</button></div></form>`);
  const roleSel = $("#uf-role", root), sellerSel = $("#uf-seller", root);
  const sellerField = sellerSel.closest(".field");
  const sellerLabel = sellerField ? sellerField.querySelector("label") : null;
  const sellerHelpEl = $("#uf-seller-help", root);
  sellerSel.setAttribute("aria-describedby", "uf-seller-help");
  const clearSellerError = () => {
    if (sellerField) sellerField.classList.remove("field-error");
    sellerSel.removeAttribute("aria-invalid");
    if (sellerHelpEl) sellerHelpEl.textContent = sellerHelp(roleSel.value);
  };
  const showSellerError = (message) => {
    if (sellerField) sellerField.classList.add("field-error");
    sellerSel.setAttribute("aria-invalid", "true");
    if (sellerHelpEl) sellerHelpEl.textContent = message;
  };
  const toggle = () => {
    const isSellerAccess = roleSel.value === "vendedor";
    sellerSel.disabled = !isSellerAccess;
    if (sellerLabel) sellerLabel.innerHTML = "Vendedor vinculado" + (isSellerAccess
      ? ` <span class="req" aria-hidden="true">*</span><span class="sr-only" style="position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap"> (obrigatório)</span>`
      : "");
    clearSellerError();
  };
  roleSel.addEventListener("change", toggle); toggle();
  sellerSel.addEventListener("change", () => { if (sellerSel.value) clearSellerError(); });
  $("[data-cancel]", root).addEventListener("click", requestCloseModal);
  wireForm("user-form", (form) => {
    const role = val(form, "uf-role");
    const sellerId = role === "vendedor" ? (val(form, "uf-seller") || null) : null;
    if (role === "vendedor" && !sellerId) {
      const message = hasSellers ? "Selecione o vendedor vinculado para continuar." : noSellerHelp;
      showSellerError(message);
      const err = new Error(message);
      err.focusEl = sellerSel;
      throw err;
    }
    const data = { role, sellerId };
    if (!user) { data.name = val(form, "uf-name"); data.email = val(form, "uf-email"); }
    const pass = val(form, "uf-pass");
    if (!user && !pass)
      throw new Error("Crie uma senha inicial com no mínimo 12 caracteres, de preferência uma frase-senha.");
    if (pass && pass.length < 12)
      throw new Error("A senha precisa ter no mínimo 12 caracteres. Use uma frase-senha fácil de lembrar e difícil de adivinhar.");
    if (pass) data.password = pass;
    if (user) data.active = val(form, "uf-active") === "sim";
    return data;
  }, (data) => user ? put("/api/users/" + user.id, data) : post("/api/users", data),
  user ? "Acesso atualizado." : "Acesso criado. Passe o e-mail e a senha inicial para a pessoa.");
}
function admFormModal(adm) {
  const root = openModal(adm ? "Editar administradora" : "Nova administradora", "",
    `<form id="adm-form" novalidate><div class="form-grid">
      ${field("Nome da administradora", textIn("adm-name", adm && adm.name, "Ex.: Promove Consórcio"), { id: "adm-name", required: true, full: true })}
      <div class="field full"><label class="check-card"><input type="checkbox" id="adm-linear" ${adm && adm.linear ? "checked" : ""}>
        <span><strong>Linear (sem adesão)</strong><small>Entra na gratificação de 0,1% do mês quando o vendedor bate a meta mensal da administradora principal.</small></span></label></div>
      <div class="field full"><label class="check-card"><input type="checkbox" id="adm-award-primary" ${adm && adm.awardPrimary ? "checked" : ""}>
        <span><strong>Administradora principal da premiação</strong><small>É ela que define a meta mensal, o salário, o percentual de premiação, a gratificação linear e os padrões da premiação. Só uma administradora pode ser a principal por vez: marcar esta desmarca a anterior. Renomear a administradora não desliga essa marcação.</small></span></label></div>
    </div><div id="form-error" style="margin-top:16px"></div>
    <div class="modal-actions"><button type="button" class="btn btn-ghost" data-cancel>Cancelar</button>
    <button type="submit" class="btn btn-gold">${adm ? "Salvar" : "Cadastrar"}</button></div></form>`);
  $("[data-cancel]", root).addEventListener("click", requestCloseModal);
  wireForm("adm-form", (form) => ({ name: val(form, "adm-name"), linear: $("#adm-linear", form).checked,
      awardPrimary: $("#adm-award-primary", form).checked }),
    (data) => adm ? put("/api/administradoras/" + adm.id, data) : post("/api/administradoras", data),
    adm ? "Administradora atualizada." : "Administradora cadastrada.");
}
function goalModal() {
  const root = openModal("Meta da empresa", "A meta mensal de vendas aprovadas da SS Capital Prime (rumo aos R$ 5 milhões, depois R$ 10 milhões e R$ 15 milhões).",
    `<form id="goal-form" novalidate><div class="form-grid">
      ${field("Meta mensal (R$)", moneyIn("goal-value", D().settings.companyGoal), { id: "goal-value", money: true, required: true, full: true })}
    </div><div id="form-error" style="margin-top:16px"></div>
    <div class="modal-actions"><button type="button" class="btn btn-ghost" data-cancel>Cancelar</button>
    <button type="submit" class="btn btn-gold">Salvar meta</button></div></form>`);
  $("[data-cancel]", root).addEventListener("click", requestCloseModal);
  wireForm("goal-form", (form) => ({ companyGoal: moneyVal(form, "goal-value") }),
    (data) => put("/api/settings", data), "Meta da empresa atualizada.");
}
function changePasswordModal() {
  const root = openModal("Minha senha", "Troque a senha do seu acesso ao CRM.",
    `<form id="pass-form" novalidate><div class="form-grid">
      ${field("Senha atual", `<input id="pw-current" type="password" autocomplete="current-password">`, { id: "pw-current", required: true, full: true })}
      ${field("Nova senha", `<input id="pw-next" type="password" autocomplete="new-password" minlength="12">`, { id: "pw-next", required: true, full: true, help: "Mínimo de 12 caracteres. Use uma frase-senha fácil de lembrar e difícil de adivinhar. Senhas comuns são recusadas." })}
    </div><div id="form-error" style="margin-top:16px"></div>
    <div class="modal-actions"><button type="button" class="btn btn-ghost" data-cancel>Cancelar</button>
    <button type="submit" class="btn btn-gold">Trocar senha</button></div></form>`);
  $("[data-cancel]", root).addEventListener("click", requestCloseModal);
  wireForm("pass-form", (form) => {
    const next = val(form, "pw-next");
    if (next.length < 12)
      throw new Error("A nova senha precisa ter no mínimo 12 caracteres. Use uma frase-senha fácil de lembrar e difícil de adivinhar.");
    return { current: val(form, "pw-current"), next };
  },
    (data) => post("/api/change-password", data), "Senha trocada com sucesso.");
}


/* ============================================================
   BACKUP (só gestor): baixa o JSON de GET /api/backup com o
   cookie da sessão, tratando erro em português. O arquivo contém
   dados sensíveis: confirmação antes e aviso de guarda segura.
   ============================================================ */
function backupFilename(disposition) {
  const fallback = "crm-ss-capital-prime-backup-" + todaySP() + ".json";
  let name = "";
  if (disposition) {
    const star = /filename\*=UTF-8''([^;]+)/i.exec(disposition);
    const plain = /filename="?([^";]+)"?/i.exec(disposition);
    if (star) {
      try { name = decodeURIComponent(star[1].trim().replace(/^"|"$/g, "")); }
      catch (e) { name = ""; }
    }
    if (!name && plain) name = plain[1].trim();
  }
  name = String(name || "").split(/[\\/]/).pop()
    .replace(/[\u0000-\u001f"]/g, "").trim();
  return name || fallback;
}
async function downloadBackupFile() {
  const generation = sessionGeneration;
  let res;
  try {
    res = await fetch("/api/backup", {
      credentials: "same-origin",
      headers: { "X-CRM-Tab": CRM_TAB_ID }
    });
  } catch (e) {
    throw new Error("Não consegui baixar o backup agora. Confira sua conexão e tente de novo.");
  }
  if (!res.ok) {
    let body = null;
    try { body = await res.json(); } catch (e) { /* erro sem corpo legível */ }
    const err = new Error((body && body.error)
      || "Não consegui baixar o backup agora. Tente de novo em instantes.");
    err.status = res.status;
    if (res.status === 401) err.sessionEnded = handleUnauthorized("/api/backup", generation);
    throw err;
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = backupFilename(res.headers.get("Content-Disposition"));
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}
function backupModal() {
  if (!isGestor()) return;
  const root = openModal("Baixar backup do CRM", "",
    `<p style="line-height:1.55;margin:0">O backup é um arquivo com uma cópia dos dados do CRM para guardar fora do sistema.</p>
    <p style="line-height:1.55"><strong>Atenção: o arquivo contém dados sensíveis da empresa</strong> — clientes, documentos listados, hashes de senha e demais cadastros. Quem tiver o arquivo tem acesso a essas informações.</p>
    <p style="line-height:1.55;margin:0">Guarde o backup em <strong>local seguro</strong> (pasta protegida ou mídia guardada com você), <strong>fora de computador público</strong> ou compartilhado. Não envie o arquivo para pessoas sem necessidade.</p>
    <div class="modal-actions">
      <button type="button" class="btn btn-ghost" data-backup-cancel>Cancelar</button>
      <button type="button" class="btn btn-gold" id="backup-go">Baixar backup</button>
    </div>`);
  $("[data-backup-cancel]", root).addEventListener("click", requestCloseModal);
  const go = $("#backup-go", root);
  go.addEventListener("click", async () => {
    go.disabled = true;
    go.setAttribute("aria-busy", "true");
    go.textContent = "Preparando backup…";
    try {
      await downloadBackupFile();
      closeModal();
      toast("Backup baixado. Guarde o arquivo em local seguro, fora de computador público.");
    } catch (e) {
      if (e && e.sessionEnded) return;
      toast(userErrorMessage(e), true);
      go.disabled = false;
      go.removeAttribute("aria-busy");
      go.textContent = "Baixar backup";
    }
  });
}

/* ============================================================
   Ações da tela (delegação de cliques e filtros)
   ============================================================ */
function bindScreen() {
  const app = $("#app");
  app.onclick = async (ev) => {
    const el = ev.target.closest("[data-action]");
    if (!el) return;
    const action = el.dataset.action, id = el.dataset.id;
    try {
      switch (action) {
        case "tab": {
          const targetTab = (el.dataset.tab === "bordero" || el.dataset.tab === "comissoes" || el.dataset.tab === "premiacao") && !isGestor() ? "painel" : el.dataset.tab;
          const goTab = () => { S.tab = targetTab; renderApp(); window.scrollTo({ top: 0 }); };
          if (targetTab !== S.tab && S.tab === "comissoes")
            confirmCommissionDraftLeave(goTab);
          else goTab();
          break;
        }
        case "show-more": {
          const cur = listLimits[el.dataset.list];
          if (cur) cur.limit += LIST_PAGE;
          renderKeepingFocus(`[data-action="show-more"][data-list="${el.dataset.list}"]`);
          break;
        }
        case "toggle-sidebar": {
          const collapsed = prefGet("ss-sidebar") !== "collapsed";
          prefSet("ss-sidebar", collapsed ? "collapsed" : "expanded");
          renderApp();
          break;
        }
        case "top": window.scrollTo({ top: 0, behavior: "smooth" }); break;
        case "enter-tv": await enterTvMode(); break;
        case "reload-page": location.reload(); break;
        case "toggle-theme": {
          const dark = !isDarkTheme();
          prefSet("ss-theme", dark ? "dark" : "light");
          applyTheme();
          $$('[data-action="toggle-theme"]').forEach((chip) => {
            chip.innerHTML = (dark ? "Modo claro " : "Modo escuro ") + (dark ? SUN_ICON : MOON_ICON);
            chip.setAttribute("aria-pressed", String(dark));
          });
          toast(dark ? "Modo escuro ligado." : "Modo claro ligado.");
          break;
        }
        case "toggle-sound": {
          const on = !celebrationSoundOn();
          prefSet(CELEBRATION_SOUND_KEY, on ? "on" : "off");
          if (on) { preloadCelebrationSounds(); unlockCelebrationSound(); }
          else stopCelebrationSound();
          $$('[data-action="toggle-sound"]').forEach((chip) => {
            chip.innerHTML = (on ? "Som ligado " : "Som desligado ") + (on ? SOUND_ON_ICON : SOUND_OFF_ICON);
            chip.setAttribute("aria-pressed", String(on));
          });
          toast(on ? "Som de comemoração ligado: aplausos e fogos ao fechar venda." : "Som de comemoração desligado.");
          break;
        }
        case "train-open": { S.trainOpen = el.dataset.track || null; renderApp(); break; }
        case "train-vendas-mode": { S.trainVendasMode = el.dataset.mode; renderApp(); break; }
        case "sim-reset": { S.sim = null; renderApp(); break; }
        case "sim-start": {
          const r = await api("/api/training/sim/start", { method: "POST", body: { personaId: el.dataset.persona || "" } });
          S.sim = { sessionId: r.sessionId, persona: r.persona, canal: r.canal, temp: r.temp, step: 0,
            msgs: [{ who: "cliente", text: r.abertura }], verdict: null };
          renderApp(); break;
        }
        case "sim-reply": {
          const ta = document.getElementById("sim-text");
          const text = ta ? ta.value.trim() : "";
          if (!text) { toast("Escreva ou dite sua fala primeiro.", true); break; }
          const r = await api("/api/training/sim/reply", { method: "POST",
            body: { sessionId: S.sim.sessionId, text } });
          S.sim.msgs.push({ who: "vendedor", text, score: r.score, goods: r.goods, bads: r.bads });
          S.sim.temp = r.temp; S.sim.step = r.step;
          if (r.cliente) S.sim.msgs.push({ who: "cliente", text: r.cliente });
          if (r.done) { S.sim.verdict = r.verdict; S.trainData = null; }
          renderApp(); break;
        }
        case "train-celebrate": {
          await api("/api/training/celebrate", { method: "POST", body: {} });
          S.trainData = null; renderApp(); break;
        }
        case "train-done": case "train-quiz": case "train-practice": {
          const item = el.dataset.item; let score = null;
          if (action === "train-quiz") {
            const picked = document.querySelector(`input[name="quiz-${item}"]:checked`);
            if (!picked) { toast("Escolha uma resposta primeiro.", true); break; }
            if (Number(picked.value) !== Number(el.dataset.correct)) {
              toast("Não foi dessa vez — releia a aula e tente de novo, águia!", true); break;
            }
            score = 10;
          }
          if (action === "train-practice") {
            const ta = document.getElementById("practice-" + item);
            const text = ta ? ta.value.trim() : "";
            if (text.length < 40) { toast("Fale/escreva um pouco mais (mínimo 40 caracteres).", true); break; }
            score = Math.min(10, 7 + Math.floor(text.length / 200));
          }
          await api("/api/training/progress", { method: "POST", body: { itemId: item, score } });
          S.trainData = null; toast("Etapa concluída! 🎉"); renderApp(); break;
        }
        case "train-mic": {
          const Rec = window.SpeechRecognition || window.webkitSpeechRecognition;
          const ta = el.dataset.item === "sim" ? document.getElementById("sim-text") : document.getElementById("practice-" + el.dataset.item);
          if (!Rec || !ta) { toast("Este aparelho não dita aqui — escreva sua fala.", true); break; }
          const rec = new Rec(); rec.lang = "pt-BR"; rec.interimResults = false;
          rec.onresult = (e) => { ta.value += (ta.value ? " " : "") + e.results[0][0].transcript; };
          rec.onerror = () => toast("Não consegui ouvir — tente de novo ou escreva.", true);
          rec.start(); toast("Ouvindo… pode falar 🎙️"); break;
        }
        case "train-goal-save": {
          const input = document.getElementById("train-goal");
          await api("/api/training/goal", { method: "PUT", body: { goal: Number(input && input.value) } });
          S.trainData = null; toast("Meta dos Treinamentos salva."); renderApp(); break;
        }
        case "train-unlock": {
          await api("/api/training/unlock", { method: "POST",
            body: { sellerId: el.dataset.seller, unlocked: el.dataset.unlocked === "1" } });
          S.trainData = null; renderApp(); break;
        }
        case "train-cert": {
          const data = S.trainData; const done = trainDoneMap(data);
          const rows = Object.values(done).filter((x) => x.itemId.startsWith(el.dataset.prefix));
          const scored = rows.filter((x) => x.score != null);
          const avg = scored.length ? (scored.reduce((a, x) => a + x.score, 0) / scored.length).toFixed(1).replace(".", ",") : "—";
          const code = "SS-TREINO-" + Math.abs([...(data.name + el.dataset.track)].reduce((a, c) => a * 31 + c.charCodeAt(0) | 0, 7)).toString(36).toUpperCase();
          const w = window.open("", "_blank");
          if (w) {
            /* Certificado no modelo visual do Flavio (2026-12-28):
               azul-marinho escuro, faixas douradas diagonais nos
               cantos, logomarca oficial no topo, selo dourado SS com
               fitas azuis, nome em cursiva sobre linha dourada e as
               assinaturas dos representantes para assinar à mão (sem
               rubrica inventada). Sem carga horária inventada: o
               texto não afirma horas que o CRM não mede. Vale para
               Vendas, Oratória e Organização Financeira; imprime em A4 paisagem. */
            const logoUrl = new URL(brandLogoUrl(), window.location.href).href;
            const hoje = new Date().toLocaleDateString("pt-BR",
              { day: "numeric", month: "long", year: "numeric" });
            w.document.write(`<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8">
            <title>Certificado — ${esc(el.dataset.track)} — SS Capital Prime</title><style>
            @page{size:A4 landscape;margin:0}
            *{box-sizing:border-box;-webkit-print-color-adjust:exact;print-color-adjust:exact}
            body{margin:0;font-family:Georgia,"Times New Roman",serif;background:#040b21;color:#eef1f8}
            .folha{width:297mm;height:210mm;margin:0 auto;position:relative;overflow:hidden;
              background:radial-gradient(ellipse at 50% 38%,#12295e 0%,#0a1c44 52%,#050f2b 100%);
              padding:10mm 18mm 8mm;text-align:center}
            .faixa{position:absolute;width:120mm;height:7mm;transform:rotate(-38deg);
              background:linear-gradient(90deg,#8a6d1c,#f6dd8a 45%,#c9a227 70%,#8a6d1c)}
            .faixa.f1{top:-2mm;left:-42mm}.faixa.f2{top:6mm;left:-46mm;height:2.2mm;opacity:.85}
            .faixa.f3{bottom:-2mm;right:-42mm}.faixa.f4{bottom:6mm;right:-46mm;height:2.2mm;opacity:.85}
            .moldura{position:absolute;inset:5mm;border:.35mm solid rgba(217,188,95,.75);pointer-events:none}
            .logo{height:24mm}
            .selo{position:absolute;top:13mm;right:17mm;width:25mm;text-align:center}
            .medalha{width:21mm;height:21mm;margin:0 auto;border-radius:50%;position:relative;z-index:1;
              background:radial-gradient(circle at 35% 30%,#fff3c4,#e9c85e 45%,#b8912a 78%,#8a6d1c);
              border:.7mm solid #f6dd8a;box-shadow:0 1.5mm 4mm rgba(0,0,0,.5);
              display:flex;align-items:center;justify-content:center;
              font-size:8.5mm;font-weight:700;color:#5a4308;letter-spacing:.4mm}
            .fitas{display:flex;justify-content:center;gap:2mm;margin-top:-3mm}
            .fita{width:6mm;height:15mm;background:linear-gradient(#1d4396,#0a1c44);
              clip-path:polygon(0 0,100% 0,100% 100%,50% 82%,0 100%)}
            h1{margin:2mm 0 0;font-size:16mm;letter-spacing:3mm;text-transform:uppercase;font-weight:700;
              color:#e8ecf4;text-shadow:0 .6mm 1.2mm rgba(0,0,0,.55)}
            .sub{display:flex;align-items:center;justify-content:center;gap:5mm;margin-top:1mm;
              color:#e9c85e;font-size:5.5mm;letter-spacing:2.4mm;text-transform:uppercase}
            .sub:before,.sub:after{content:"";width:34mm;border-top:.35mm solid #c9a227}
            .certificamos{margin:4mm 0 0;font-size:5mm;font-style:italic;color:#cfd8ee}
            .nome{margin:1mm auto 0;max-width:220mm;font-family:"Segoe Script","Brush Script MT","Apple Chancery",cursive;
              font-size:13mm;line-height:1.25;color:#fff;text-transform:capitalize;
              border-bottom:.4mm solid #d9bc5f;padding:0 8mm 1mm}
            .texto{margin:4mm auto 0;max-width:222mm;font-size:5.1mm;line-height:1.5;color:#e6ebf7}
            .texto strong{color:#f6dd8a}
            .juntos{display:flex;align-items:center;justify-content:center;gap:5mm;margin-top:5mm;
              color:#e9c85e;font-size:5mm;letter-spacing:1.8mm;text-transform:uppercase}
            .juntos:before,.juntos:after{content:"";width:30mm;border-top:.35mm solid #c9a227}
            .assinaturas{display:flex;justify-content:space-between;margin:8mm 8mm 0}
            .assinatura{width:78mm}
            .linha{border-bottom:.4mm solid #d9bc5f;height:11mm}
            .quem{margin-top:2mm;font-size:5mm;font-weight:700;color:#fff}
            .cargo{font-size:3.7mm;color:#cfd8ee;margin-top:.6mm}
            .local{margin:5mm 0 0;font-size:4.2mm;color:#cfd8ee}
            .codigo{margin:1.2mm 0 0;font-size:3.4mm;color:#93a5cc;letter-spacing:.4mm}
            @media screen{body{padding:8mm 0}.folha{box-shadow:0 4mm 14mm rgba(0,0,0,.6)}}
            </style></head><body><div class="folha">
            <div class="faixa f1"></div><div class="faixa f2"></div>
            <div class="faixa f3"></div><div class="faixa f4"></div><div class="moldura"></div>
            <div class="selo"><div class="medalha">SS</div>
              <div class="fitas"><div class="fita"></div><div class="fita"></div></div></div>
            <img class="logo" src="${esc(logoUrl)}" alt="SS Capital Prime Empreendimentos">
            <h1>Certificado</h1><div class="sub">De Participação</div>
            <p class="certificamos">Certificamos que</p>
            <div class="nome">${esc(data.name)}</div>
            <p class="texto">participou e concluiu com êxito o treinamento de
            <strong>${esc(el.dataset.track)}</strong>, etapa por etapa, com nota média
            <strong>${avg}</strong>, realizado em ${hoje}, visando ao desenvolvimento
            de competências e ao aprimoramento profissional.</p>
            <div class="juntos">Juntos, conquistamos mais</div>
            <div class="assinaturas">
              <div class="assinatura"><div class="linha"></div>
                <div class="quem">Flavio Souza</div>
                <div class="cargo">Representante — SS Capital Prime Empreendimentos</div></div>
              <div class="assinatura"><div class="linha"></div>
                <div class="quem">Mikaele Souza</div>
                <div class="cargo">Representante — SS Capital Prime Empreendimentos</div></div>
            </div>
            <p class="local">Tucuruí, ${hoje}</p>
            <p class="codigo">Código de verificação ${code} · Grandes sonhos, conquistas reais.</p>
            </div><script>window.onload=function(){window.print()}<\/script></body></html>`);
            w.document.close(); }
          break;
        }
        case "prem-periodo": {
          S.premPeriodo = el.dataset.periodo || "mes";
          S.premError = ""; premFailedKey = "";
          renderApp();
          break;
        }
        case "prem-prev":
        case "prem-next": {
          const data = S.premData && S.premKey === premKey() ? S.premData : null;
          const ref = data ? (action === "prem-prev" ? data.prevRef : data.nextRef)
            : shiftMonth(S.premRef, action === "prem-prev" ? -1 : 1);
          if (ref) S.premRef = ref;
          S.premError = ""; premFailedKey = "";
          renderApp();
          break;
        }
        case "prem-retry":
          premFailedKey = ""; premFailedAt = 0; S.premError = "";
          renderApp();
          break;
        case "roulette-spin": await rouletteSpinNow(); break;
        case "roulette-clear-history": rouletteClearHistory(); break;
        case "roulette-save":
          if (await rouletteSaveConfig()) {
            toast("Prêmios secretos salvos. A TV já está com a roleta atualizada. 🎁");
            renderApp();
          }
          break;
        case "roulette-add-prize": {
          if (!rouletteDraft) rouletteDraft = { prizes: [], spinnerName: "", reason: "", durationSec: 20 };
          if (rouletteDraft.prizes.length < 16) {
            rouletteDraft.prizes.push("Prêmio secreto " + (rouletteDraft.prizes.length + 1));
          }
          renderApp();
          break;
        }
        case "roulette-remove-prize": {
          const idx = Number(el.dataset.index);
          if (rouletteDraft && rouletteDraft.prizes.length > 4) {
            rouletteDraft.prizes.splice(idx, 1);
          }
          renderApp();
          break;
        }
        case "roulette-test-sound": rouletteTestSound(); break;
        case "roulette-toggle-sound": {
          const on = !celebrationSoundOn();
          prefSet(CELEBRATION_SOUND_KEY, on ? "on" : "off");
          if (on) { rouletteAudio(); rouletteTestSound(); }
          else { rouletteHumStop(); rouletteCrowdStop(); stopCelebrationSound(); }
          renderApp();
          break;
        }
        case "month-prev":
        case "month-next": {
          const delta = action === "month-prev" ? -1 : 1;
          const goMonth = async () => { S.month = shiftMonth(S.month, delta); await refresh(true); };
          if (S.tab === "comissoes") confirmCommissionDraftLeave(goMonth);
          else await goMonth();
          break;
        }
        case "logout":
          /* Só desconecta (TV/SSE) depois que o logout dá certo: se a
             chamada falhar, a sessão continua viva e conectada. */
          await post("/api/logout", {});
          endLocalSession();
          toast("Você saiu do CRM. Até logo!");
          break;
        case "change-password": changePasswordModal(); break;
        case "change-my-photo": {
          const input = $("#my-photo-input");
          if (input) input.click();
          break;
        }
        case "remove-my-photo":
          confirmModal("Remover sua foto", "Sua foto sai da faixa de sessão e do topo do banner, e voltam as suas iniciais. Você pode adicionar outra quando quiser.",
            "Remover foto", async () => {
              const r = await put("/api/me/photo", { photo: null });
              if (r && r.user) S.user = r.user;
              toast("Foto removida.");
            }, { destructive: true });
          break;
        case "clear-lead-filters":
          S.leadSearch = ""; S.leadStage = ""; S.leadSegment = ""; S.leadSeller = ""; S.leadSource = "";
          renderApp();
          break;
        case "new-lead": leadFormModal(null); break;
        case "edit-lead": {
          const lead = leadById(id);
          if (!lead) { toast("Este cliente não está mais na lista. Atualize a página.", true); break; }
          leadFormModal(lead); break;
        }
        case "delete-lead": {
          const lead = leadById(id);
          confirmModal("Excluir lead", `Excluir ${lead ? lead.name : "este lead"} definitivamente? Essa ação não tem volta.`,
            "Excluir lead", async () => { await del("/api/leads/" + id); toast("Lead excluído."); }, { destructive: true });
          break;
        }
        case "survey-for-lead": surveyFormModal(null, id); break;
        case "sale-for-lead": saleFormModal(null, id); break;
        case "docs-lead": documentsModal(id); break;
        case "docs-sale": {
          const sale = saleById(id);
          documentsModal(sale && sale.leadId);
          break;
        }
        case "ficha-lead": await fichaModal(id, null); break;
        case "ficha-sale": {
          const sale = saleById(id);
          await fichaModal(sale && sale.leadId, id);
          break;
        }
        case "new-survey": surveyFormModal(null, null); break;
        case "edit-survey": {
          const survey = (D().surveys || []).find((s) => s.id === id);
          if (!survey) { toast("Este levantamento não está mais na lista. Atualize a página.", true); break; }
          surveyFormModal(survey, null); break;
        }
        case "delete-survey":
          confirmModal("Excluir levantamento", "Excluir este levantamento de necessidade definitivamente?",
            "Excluir", async () => { await del("/api/surveys/" + id); toast("Levantamento excluído."); }, { destructive: true });
          break;
        case "new-sale": saleFormModal(null, null); break;
        case "new-test-sale": testSaleModal(); break;
        case "delete-test-sale": {
          const sale = saleById(id);
          confirmModal("Excluir venda de teste",
            `Excluir a venda de teste de ${sale ? fmtMoney(sale.value) : ""} (${sale ? sellerName(sale.sellerId) : ""})? Ela sai da Gamificação, do ranking e das metas na hora.`,
            "Excluir venda de teste", async () => { await del("/api/sales/" + id); toast("Venda de teste excluída. Ranking limpo!"); }, { destructive: true });
          break;
        }
        case "edit-sale":
        case "resubmit-sale": {
          const sale = saleById(id);
          if (!sale) { toast("Esta venda não está mais na lista. Atualize a página.", true); break; }
          saleFormModal(sale, null); break;
        }
        case "review-sale": {
          const sale = saleById(id);
          if (!sale) { toast("Esta venda não está mais na lista. Atualize a página.", true); break; }
          reviewModal(sale); break;
        }
        case "assembly-sale": {
          const sale = saleById(id);
          if (!sale) { toast("Esta venda não está mais na lista. Atualize a página.", true); break; }
          assemblyModal(sale); break;
        }
        case "ponto-report-approve":
          el.disabled = true;
          await post("/api/ponto-reports/" + id + "/approve", {});
          await refresh(true);
          toast("Relatório do ponto aprovado. Agora é baixar o arquivo e enviar ao contador.");
          break;
        case "ponto-report-sent":
          el.disabled = true;
          await post("/api/ponto-reports/" + id + "/sent", {});
          await refresh(true);
          toast("Envio ao contador registrado. ✓");
          break;
        case "followup-done": {
          const lead = leadById(id);
          if (!lead) { toast("Este cliente não está mais na lista. Atualize a página.", true); break; }
          followUpDoneModal(lead); break;
        }
        case "followup-postpone":
          el.disabled = true;
          await post("/api/leads/" + id + "/followup", { action: "postpone", days: Number(el.dataset.days) });
          await refresh(true);
          toast("Retorno adiado por " + plural(Number(el.dataset.days), "dia", "dias") + ".");
          break;
        case "birthday-greeted":
          el.disabled = true;
          await post("/api/leads/" + id + "/birthday-greeted", {});
          await refresh(true);
          toast("Aniversário marcado como parabenizado. 🎂");
          break;
        case "rank-notification-read":
          el.disabled = true;
          await post("/api/rank-notifications/" + id + "/read", {});
          await refresh(true);
          toast("Bora retomar teu lugar no pódio! 🏎️");
          break;
        case "rank-notification-read-all":
          el.disabled = true;
          await post("/api/rank-notifications/read-all", {});
          await refresh(true);
          toast("Avisos marcados como lidos. Bora vender! 🏎️");
          break;
        case "lead-activities": leadActivitiesModal(id); break;
        case "edit-activity": activityFormModal((D().activities || []).find((a) => a.id === id)); break;
        case "delete-activity":
          confirmModal("Excluir atividade", "Excluir este registro de atividade?",
            "Excluir", async () => { await del("/api/activities/" + id); toast("Atividade excluída."); }, { destructive: true });
          break;
        case "new-seller": sellerFormModal(null); break;
        case "edit-seller": {
          const rec = sellerById(id);
          if (!rec) { toast("Este cadastro não está mais na lista. Atualize a página.", true); break; }
          sellerFormModal(rec); break;
        }
        case "seller-profile": sellerProfileModal(sellerById(id)); break;
        case "my-photo": {
          const seller = sellerById(id);
          if (!seller) { toast("Cadastro não encontrado. Atualize a página.", true); break; }
          myPhotoModal(seller); break;
        }
        case "deactivate-seller": {
          const seller = sellerById(id);
          const leadsCount = (D().leads || []).filter((l) => l.sellerId === id).length;
          confirmModal("Desligar vendedor",
            `Desligar ${seller ? seller.name : "este vendedor"}? O login dele é desativado na hora, mas o perfil, os ${plural(leadsCount, "lead salvo", "leads salvos")}, as vendas e todo o histórico continuam no CRM. Depois, clique no nome dele em Equipe para ver os leads e redistribuir para outro vendedor.`,
            "Desligar vendedor", async () => {
              await put("/api/sellers/" + id, { active: false });
              toast("Vendedor desligado. Leads e histórico salvos no perfil dele.");
            }, { destructive: true });
          break;
        }
        case "new-team": teamFormModal(null); break;
        case "edit-team": {
          const rec = teamById(id);
          if (!rec) { toast("Este cadastro não está mais na lista. Atualize a página.", true); break; }
          teamFormModal(rec); break;
        }
        case "delete-team": {
          const team = teamById(id);
          confirmModal("Excluir equipe", `Excluir a equipe ${team ? team.name : ""}? Os vendedores NÃO são apagados — só ficam sem equipe.`,
            "Excluir equipe", async () => { await del("/api/teams/" + id); toast("Equipe excluída. Vendedores mantidos."); }, { destructive: true });
          break;
        }
        case "new-user": userFormModal(null); break;
        case "edit-user": {
          const rec = (D().users || []).find((u) => u.id === id);
          if (!rec) { toast("Este acesso não está mais na lista. Atualize a página.", true); break; }
          userFormModal(rec); break;
        }
        case "new-adm": admFormModal(null); break;
        case "edit-adm": {
          const rec = admById(id);
          if (!rec) { toast("Este cadastro não está mais na lista. Atualize a página.", true); break; }
          admFormModal(rec); break;
        }
        case "delete-adm": {
          const adm = admById(id);
          confirmModal("Excluir administradora", `Excluir ${adm ? adm.name : "esta administradora"} da lista?`,
            "Excluir", async () => { await del("/api/administradoras/" + id); toast("Administradora excluída."); }, { destructive: true });
          break;
        }
        case "pub-period":
          S.pubPeriod = el.dataset.period || "dia";
          renderKeepingFocus(`[data-action="pub-period"][data-period="${S.pubPeriod}"]`);
          break;
        case "pub-detail": {
          const pubFormEl = $("#pub-form");
          if (pubFormEl) capturePubDraft(
            isGestor() ? (S.pubFormSeller || ($("#pub-seller") || {}).value) : S.user.sellerId,
            S.pubFormDate || todaySP());
          S.pubDetailSeller = id;
          if (isGestor()) S.pubFormSeller = id;
          renderApp();
          break;
        }
        case "pub-pause-remove": {
          const pause = (pubData().pauses || []).find((x) => x.id === id);
          confirmModal("Desfazer pausa",
            `Voltar a contar a meta diária de publicações de ${pause ? (pause.sellerName || sellerName(pause.sellerId)) : "este vendedor"} em ${pause ? fmtDate(pause.date) : "este dia"}? O saldo é recalculado na hora.`,
            "Desfazer pausa", async () => {
              const r = await del("/api/publications/pause/" + id);
              toast((r && r.message) || "Pausa desfeita. Saldo recalculado.");
            }, { destructive: true });
          break;
        }
        case "pub-zero-remove": {
          const adj = (pubData().balanceAdjustments || []).find((x) => x.id === id);
          confirmModal("Desfazer retirada de saldo",
            `Devolver o saldo de ${adj ? fmtNum(adj.amount) : ""} de ${adj ? (adj.sellerName || sellerName(adj.sellerId)) : "este vendedor"}? O saldo devedor volta e a meta recalcula na hora.`,
            "Desfazer retirada", async () => {
              const r = await del("/api/publications/balance-adjustment/" + id);
              toast((r && r.message) || "Retirada desfeita. Saldo recalculado.");
            }, { destructive: true });
          break;
        }
        case "edit-goal": goalModal(); break;
        case "download-backup": backupModal(); break;
        case "commission-goto-rates": {
          const target = document.getElementById("comissoes-percentuais");
          if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
          break;
        }
        case "clear-commission-filters":
          S.comSeller = ""; S.comTeam = ""; S.comAdm = ""; S.comCode = "";
          S.comStatus = ""; S.comPeriod = "semana"; S.comWeek = todaySP();
          renderApp();
          break;
        case "commission-draft-discard": {
          const adm = admById(id);
          confirmModal("Descartar alterações da grade?",
            `Descartar as alterações não salvas da grade de ${adm ? adm.name : "esta administradora"} e voltar aos valores salvos? O que foi digitado e não salvo se perde.`,
            "Descartar alterações", async () => {
              commissionDrafts.delete(id);
              toast("Alterações descartadas. A grade voltou aos valores salvos.");
            }, { destructive: true });
          break;
        }
        case "commission-settings-save": {
          const card = document.querySelector(`[data-commission-adm="${CSS.escape(id)}"]`);
          if (!card) break;
          /* Lê do cartão e sincroniza o rascunho antes de validar:
             erro de validação ou do servidor mantém o rascunho. */
          captureCommissionDraft(card);
          const values = readCommissionCard(card);
          const schedules = {};
          let invalid = null;
          for (const code of [1, 2, 3, 4, 5, 6, 7]) {
            const list = parseSchedule(values.schedules[code]);
            if (list.some((v) => Number.isNaN(v) || v < 0 || v > 100)
              || scheduleSum(list) > 100 || list.length > 36) {
              invalid = `Código ${code}`;
            } else {
              schedules[code] = list;
            }
          }
          const percentFields = [
            [values.tax, "Imposto do CNPJ"], [values.awardPercent, "Premiação"],
            [values.awardLinear, "Gratificação linear"]
          ];
          const badPercent = percentFields.find(([value]) => value.trim()
            && (Number.isNaN(parsePercent(value))
              || parsePercent(value) < 0 || parsePercent(value) > 100));
          if (badPercent) {
            toast(`${badPercent[1]} inválido. Use um percentual de 0 a 100, ex.: 6 ou 0,6. Nada foi salvo.`, true);
            break;
          }
          if (invalid) {
            toast(`Cronograma do ${invalid} inválido. Use percentuais separados por ponto e vírgula, somando até 100%, ex.: 3,00; 0,10; 0,20.`, true);
            break;
          }
          el.disabled = true;
          try {
            const r = await put("/api/commission-settings", {
              administradoraId: id, base: values.base || "total",
              periodicity: values.periodicity || "mensal",
              taxPercent: values.tax.trim() ? parsePercent(values.tax) : null,
              award: {
                minSold: values.awardMin ? parseMoney(values.awardMin) : null,
                minimumWage: values.awardWage ? parseMoney(values.awardWage) : null,
                awardPercent: values.awardPercent.trim()
                  ? parsePercent(values.awardPercent) : null,
                linearBonusPercent: values.awardLinear.trim()
                  ? parsePercent(values.awardLinear) : null
              },
              schedules
            });
            /* Sucesso limpa o rascunho — salvo se o gestor digitou
               algo novo durante o salvamento, que continua guardado. */
            const currentDraft = commissionDrafts.get(id);
            if (!currentDraft || commissionDraftValuesEqual(currentDraft, values))
              commissionDrafts.delete(id);
            invalidateBordero();
            await refresh(true);
            toast("Grade salva." + (r && r.recalculated
              ? ` ${plural(r.recalculated, "comissão recalculada", "comissões recalculadas")} nas parcelas previstas.`
              : ""));
          } finally { el.disabled = false; }
          break;
        }
        case "commission-receive": {
          const commission = commissionById(id);
          if (commission) commissionMarkModal(commission, "receive", el.dataset.installment);
          break;
        }
        case "commission-pay": {
          const commission = commissionById(id);
          if (commission) commissionMarkModal(commission, "pay", el.dataset.installment);
          break;
        }
        case "commission-anticipate": {
          const commission = commissionById(id);
          if (commission) commissionAnticipateModal(commission, el.dataset.installment);
          break;
        }
        case "bordero-check-confirm": {
          const overrideEl = document.getElementById("bordero-override");
          const overrideReason = overrideEl ? overrideEl.value.trim() : "";
          S.borderoOverride = overrideReason;
          el.disabled = true;
          try {
            const r = await post("/api/bordero/checklist/confirm", {
              period: S.borPeriod, week: S.borWeek, month: S.month,
              sellerId: S.borSeller, teamId: S.borTeam,
              administradoraId: S.borAdm, code: S.borCode,
              status: S.borStatus, overrideReason
            });
            if (S.borderoData) {
              S.borderoData.seal = r.seal;
              S.borderoData.checklist = r.checklist;
              S.borderoData.staleSeal = null;
            }
            S.borderoOverride = "";
            renderApp();
            toast(`Borderô conferido e selado por ${r.seal.checkedByName}. PDF e planilha liberados.`);
          } catch (err) {
            toast(userErrorMessage(err), true);
          } finally { el.disabled = false; }
          break;
        }
        case "bordero-print": printBordero(); break;
        case "bordero-csv": downloadBorderoCsv(); break;
        case "bordero-retry": S.borderoError = ""; invalidateBordero(); renderApp(); break;
        case "folha-print": printFolha(); break;
        case "folha-pay-all": payAllModal(); break;
        case "payroll-print": printMonthlyPayrollReceipt(id); break;
        case "payroll-pay": payMonthlyPayrollModal(id); break;
        case "payroll-pay-all": payMonthlyPayrollModal(""); break;
        case "payroll-undo": {
          const row = S.payrollData && (S.payrollData.rows || []).find((r) => r.sellerId === id);
          confirmModal("Desfazer baixa da folha mensal",
            `Voltar a folha de ${row ? row.sellerName : "colaborador"} (${monthLabel(S.payrollMonth)}) para “a pagar”?`,
            "Desfazer baixa", async () => {
              const r = await post("/api/bordero/folha-mensal/desfazer",
                { month: S.payrollMonth, sellerId: id });
              S.payrollData = r.payroll; S.payrollKey = S.payrollMonth;
              invalidateBordero(); await refresh(true);
              toast("Baixa da folha mensal desfeita.");
            });
          break;
        }
        case "commission-adjust": adjustCommissionModal(commissionById(id)); break;
        case "commission-share-save": {
          const input = document.getElementById("share-" + id);
          const value = parsePercent(input ? input.value : "");
          if (Number.isNaN(value) || (value !== null && (value < 0 || value > 100))) {
            toast("Repasse inválido. Use um percentual de 0 a 100, ex.: 50.", true);
            break;
          }
          el.disabled = true;
          try {
            const r = await put("/api/commission-share", { sellerId: id, percent: value });
            repasseDrafts.delete(id);
            invalidateBordero();
            await refresh(true);
            toast("Repasse salvo." + (r && r.recalculated
              ? ` ${plural(r.recalculated, "comissão não paga recalculada", "comissões não pagas recalculadas")}.`
              : ""));
          } finally { el.disabled = false; }
          break;
        }
        case "commission-undo": {
          const commission = commissionById(id);
          const instN = el.dataset.installment ? Number(el.dataset.installment) : null;
          const inst = commission && instN
            ? (commission.installments || []).find((i) => i.n === instN) : null;
          confirmModal("Desfazer marcação",
            inst
              ? `Voltar a ${inst.n}ª parcela de ${sellerName(commission.sellerId)} para “${inst.status === "paga" ? "recebida, a pagar ao vendedor" : "prevista"}”?`
              : commission && commission.status === "paga"
                ? `Voltar a comissão de ${sellerName(commission.sellerId)} para “recebida, a pagar ao vendedor”?`
                : `Voltar a comissão de ${commission ? sellerName(commission.sellerId) : ""} para “a receber”?`,
            "Desfazer marcação", async () => {
              await post(`/api/commissions/${id}/undo`, instN ? { installment: instN } : {});
              invalidateBordero();
              toast("Marcação desfeita.");
            });
          break;
        }
      }
    } catch (e) {
      toast(userErrorMessage(e), true);
      if (e.status === 401) { endLocalSession(); }
    }
  };
  /* Troca de etapa direto no cartão do lead (a trava do fechado_ganho vale aqui também). */
  $$("[data-stage-for]", app).forEach((sel) => {
    sel.addEventListener("change", async () => {
      const lead = leadById(sel.dataset.stageFor);
      const previous = lead ? lead.stage : sel.value;
      sel.disabled = true;
      try {
        await put("/api/leads/" + sel.dataset.stageFor, { stage: sel.value });
        await refresh(true);
        toast(sel.value === "fechado_ganho" ? "Lead fechado (ganho)! Registre o fechamento na aba Vendas." : "Etapa atualizada.");
      } catch (e) {
        sel.value = previous; sel.disabled = false;
        if (e.missing && e.missing.length)
          openModal("Ainda não dá para fechar como ganho",
            "Para mudar para “Fechado (ganho)”, complete primeiro:",
            `<div class="missing-box"><strong>Falta:</strong><ul>${e.missing.map((m) => `<li>${esc(m)}</li>`).join("")}</ul></div>
             <div class="modal-actions"><button class="btn btn-ghost" data-close3>Entendi</button>
             <button class="btn btn-gold" data-edit-lead-now>Completar cadastro do lead</button></div>`);
        else toast(userErrorMessage(e), true);
        const closeBtn = $("[data-close3]"), editBtn = $("[data-edit-lead-now]");
        if (closeBtn) closeBtn.addEventListener("click", requestCloseModal);
        if (editBtn) editBtn.addEventListener("click", () => leadFormModal(lead));
      }
    });
  });
  /* Troca de foto do usuário logado (faixa de sessão). */
  const myPhotoInput = $("#my-photo-input", app);
  if (myPhotoInput && !myPhotoInput.dataset.boundPhoto) {
    myPhotoInput.dataset.boundPhoto = "1";
    myPhotoInput.addEventListener("change", () => {
      const file = myPhotoInput.files && myPhotoInput.files[0];
      myPhotoInput.value = "";
      if (!file) return;
      const generation = sessionGeneration;
      const userId = S.user ? S.user.id : null;
      const stillMine = () => generation === sessionGeneration
        && S.user && S.user.id === userId && myPhotoInput.isConnected;
      readPhotoFile(file, async (dataUrl) => {
        if (!dataUrl || !stillMine()) return; /* foto não cai na conta seguinte */
        try {
          const r = await put("/api/me/photo", { photo: dataUrl });
          if (r && r.user) S.user = r.user;
          await refresh(true);
          toast("Foto atualizada. Ficou premium!");
        } catch (e) {
          if (e && e.sessionEnded) return;
          toast(userErrorMessage(e), true);
        }
      }, stillMine);
    });
  }
  /* Filtros de leads (busca sem perder o foco). */
  const search = $("#lead-search", app);
  if (search) {
    let timer = null;
    search.addEventListener("input", () => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        S.leadSearch = search.value;
        /* Trocou de aba durante o debounce: guarda o texto p/ voltar,
           mas não redesenha a outra aba por cima dela. */
        if (S.tab !== "leads" || !search.isConnected) return;
        const pos = search.selectionStart;
        renderApp();
        const again = $("#lead-search");
        if (again) { again.focus(); again.setSelectionRange(pos, pos); }
      }, 280);
    });
  }
  const stageF = $("#lead-stage", app), segmentF = $("#lead-segment", app), sellerF = $("#lead-seller", app);
  if (stageF) stageF.addEventListener("change", () => { S.leadStage = stageF.value; renderKeepingFocus("#lead-stage"); });
  if (segmentF) segmentF.addEventListener("change", () => { S.leadSegment = segmentF.value; renderKeepingFocus("#lead-segment"); });
  if (sellerF) sellerF.addEventListener("change", () => { S.leadSeller = sellerF.value; renderKeepingFocus("#lead-seller"); });
  const leadSourceF = $("#lead-source", app);
  if (leadSourceF) leadSourceF.addEventListener("change", () => { S.leadSource = leadSourceF.value; renderKeepingFocus("#lead-source"); });
  const saleSourceF = $("#sale-source", app);
  if (saleSourceF) saleSourceF.addEventListener("change", () => { S.saleSource = saleSourceF.value; renderKeepingFocus("#sale-source"); });
  /* Filtros de comissões. */
  const comFilters = [
    ["#com-seller", "comSeller"], ["#com-team", "comTeam"], ["#com-adm", "comAdm"],
    ["#com-code", "comCode"], ["#com-status", "comStatus"]
  ];
  for (const [selector, key] of comFilters) {
    const sel = $(selector, app);
    if (sel) sel.addEventListener("change", () => { S[key] = sel.value; renderKeepingFocus(selector); });
  }
  /* Meta/salário da premiação com máscara de dinheiro (digitar
     400000 vira 400.000,00, nunca R$ 4.000,00). */
  $$("input[data-award-min], input[data-award-wage]", app).forEach((inp) => {
    inp.addEventListener("input", () => { inp.value = maskMoneyValue(inp.value); });
    inp.addEventListener("focus", () => inp.select());
  });
  /* Grade única editável: total do código recalcula ao digitar. */
  $$("[data-rate-code]", app).forEach((input) => {
    input.addEventListener("input", () => {
      const box = input.closest(".commission-rate");
      const totalEl = box && $("[data-schedule-total]", box);
      const hintEl = box && $("[data-schedule-hint]", box);
      const list = parseSchedule(input.value);
      const invalid = list.some((v) => Number.isNaN(v) || v < 0 || v > 100)
        || scheduleSum(list) > 100 || list.length > 36;
      input.classList.toggle("input-invalid", invalid);
      if (totalEl) totalEl.textContent = invalid ? "⚠ conferir"
        : list.length ? fmtPercent(scheduleSum(list)) : "—";
      if (hintEl) hintEl.textContent = invalid
        ? "Percentuais separados por ponto e vírgula, somando até 100%"
        : list.length
          ? `${plural(list.length, "parcela", "parcelas")} · 1ª de ${fmtPercent(list[0])}`
          : "Em branco = sem grade neste código";
    });
  });
  /* Rascunho da grade: captura todos os campos do cartão a cada
     digitação/troca, sem redesenhar nem roubar o foco. */
  $$("[data-commission-adm]", app).forEach((card) => {
    card.addEventListener("input", () => captureCommissionDraft(card));
    card.addEventListener("change", () => captureCommissionDraft(card));
  });
  /* Simulação de comissão/premiação (só gestor): recalcula o
     resultado ao digitar, sem gravar nada e sem perder o foco. */
  $$("[data-sim-field]", app).forEach((input) => {
    const apply = () => {
      const key = input.dataset.simField;
      if (key === "sim-seller") S.simSeller = input.value;
      else if (key === "sim-adm") S.simAdm = input.value;
      else if (key === "sim-segment") S.simSegment = input.value;
      else if (key === "sim-code") S.simCode = input.value;
      else if (key === "sim-date") S.simDate = input.value || todaySP();
      else {
        input.value = maskMoneyValue(input.value);
        const value = parseMoney(input.value);
        if (key === "sim-card") S.simCard = value;
        else if (key === "sim-sold-month") S.simSoldMonth = value;
        else if (key === "sim-sold-linear") S.simSoldLinear = value;
      }
      const result = $("#sim-result", app);
      if (result) result.innerHTML = simResultHtml();
    };
    input.addEventListener(input.tagName === "SELECT" ? "change" : "input", apply);
  });
  const comPeriodScope = $("#com-period-scope", app);
  if (comPeriodScope) comPeriodScope.addEventListener("change", () => {
    S.comPeriod = comPeriodScope.value; renderKeepingFocus("#com-period-scope");
  });
  const comWeek = $("#com-week", app);
  if (comWeek) comWeek.addEventListener("change", () => { S.comWeek = comWeek.value || todaySP(); renderKeepingFocus("#com-week"); });
  /* Filtros do borderô/folha (só gestor; servidor também recusa os demais). */
  const borFilters = [
    ["#bor-seller", "borSeller"], ["#bor-team", "borTeam"], ["#bor-adm", "borAdm"],
    ["#bor-code", "borCode"], ["#bor-status", "borStatus"], ["#pay-seller", "paySeller"]
  ];
  for (const [selector, key] of borFilters) {
    const sel = $(selector, app);
    if (sel) sel.addEventListener("change", () => { S[key] = sel.value; renderKeepingFocus(selector); });
  }
  const borPeriodScope = $("#bor-period-scope", app);
  if (borPeriodScope) borPeriodScope.addEventListener("change", () => {
    S.borPeriod = borPeriodScope.value; renderKeepingFocus("#bor-period-scope");
  });
  const borWeek = $("#bor-week", app);
  if (borWeek) borWeek.addEventListener("change", () => { S.borWeek = borWeek.value || todaySP(); renderKeepingFocus("#bor-week"); });
  const payPeriodScope = $("#pay-period-scope", app);
  if (payPeriodScope) payPeriodScope.addEventListener("change", () => {
    S.payPeriod = payPeriodScope.value; renderKeepingFocus("#pay-period-scope");
  });
  const payWeek = $("#pay-week", app);
  if (payWeek) payWeek.addEventListener("change", () => { S.payWeek = payWeek.value || todaySP(); renderKeepingFocus("#pay-week"); });
  /* Motivo de liberação do borderô: rascunho sobrevive a re-render
     (festa/refresh) sem precisar clicar em confirmar p/ guardar. */
  const borderoOverride = $("#bordero-override", app);
  if (borderoOverride) borderoOverride.addEventListener("input", () => {
    S.borderoOverride = borderoOverride.value;
  });
  /* Repasse do vendedor: rascunho por vendedor sobrevive a troca de
     aba e re-render, no padrão da grade de comissão. */
  $$("[data-share-seller]", app).forEach((input) => {
    input.addEventListener("input", () => {
      const sellerId = input.dataset.shareSeller;
      const seller = sellerById(sellerId);
      const saved = percentInputValue(seller ? seller.commissionSharePercent : null);
      if (input.value === saved) repasseDrafts.delete(sellerId);
      else repasseDrafts.set(sellerId, input.value);
    });
  });
  /* Publicações: troca de vendedor/data recarrega meta e lançamento
     já salvo daquele dia (correção sem apagar o original). */
  const pubSeller = $("#pub-seller", app), pubDate = $("#pub-date", app);
  const pubFormSellerId = () => isGestor()
    ? (S.pubFormSeller || (pubSeller && pubSeller.value) || "") : S.user.sellerId;
  if (pubSeller) pubSeller.addEventListener("change", () => {
    capturePubDraft(pubFormSellerId(), S.pubFormDate || todaySP());
    S.pubFormSeller = pubSeller.value; S.pubDetailSeller = pubSeller.value;
    renderKeepingFocus("#pub-seller");
  });
  if (pubDate) pubDate.addEventListener("change", () => {
    capturePubDraft(pubFormSellerId(), S.pubFormDate || todaySP());
    S.pubFormDate = pubDate.value || todaySP();
    renderKeepingFocus("#pub-date");
  });
  const pubInputs = $$("[data-pub-channel]", app);
  if (pubInputs.length) {
    const updatePubTotal = () => {
      capturePubDraft(pubFormSellerId(), S.pubFormDate || todaySP());
      const total = pubInputs.reduce((sum, input) =>
        sum + (Math.max(0, Math.round(Number(input.value) || 0))), 0);
      const totalEl = $("#pub-total", app), noteEl = $("#pub-live-note", app);
      const goalRaw = ($(".pub-goal", app) || {}).dataset
        ? $(".pub-goal", app).dataset.pubGoal : "";
      const goal = goalRaw === "" || goalRaw == null ? null : Number(goalRaw);
      if (totalEl) totalEl.textContent = fmtNum(total);
      if (noteEl) noteEl.textContent = goal == null
        ? "· confira os números reais do dia"
        : goal - total > 0 ? `· faltam ${fmtNum(goal - total)}` : "· meta batida";
    };
    pubInputs.forEach((input) => input.addEventListener("input", updatePubTotal));
    const pubLinks = $("#pub-links", app);
    if (pubLinks) pubLinks.addEventListener("input", () =>
      capturePubDraft(pubFormSellerId(), S.pubFormDate || todaySP()));
  }
  const pubForm = $("#pub-form", app);
  if (pubForm) pubForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const btn = $("#pub-save", pubForm);
    const errBox = $("#pub-form-error", pubForm);
    const channels = {};
    for (const [channelId] of PUB_CHANNELS) {
      const input = $("#pub-" + channelId, pubForm);
      channels[channelId] = input && input.value !== "" ? Number(input.value) : 0;
    }
    if (btn) { btn.disabled = true; btn.setAttribute("aria-busy", "true"); btn.textContent = "Salvando…"; }
    if (errBox) errBox.innerHTML = "";
    const submitSellerId = isGestor()
      ? ($("#pub-seller", pubForm) || {}).value : S.user.sellerId;
    const submitDate = ($("#pub-date", pubForm) || {}).value || todaySP();
    capturePubDraft(submitSellerId, submitDate);
    try {
      const r = await post("/api/publications", {
        sellerId: isGestor() ? submitSellerId : undefined,
        date: submitDate,
        channels,
        links: ($("#pub-links", pubForm) || {}).value || ""
      });
      pubDrafts.delete(pubDraftKey(r.entry.sellerId, r.entry.date));
      S.pubDetailSeller = r.entry.sellerId;
      if (isGestor()) S.pubFormSeller = r.entry.sellerId;
      await refresh(true);
      toast(r.message + (r.repeatedLinks && r.repeatedLinks.length
        ? ` ${plural(r.repeatedLinks.length, "link repetido foi ignorado", "links repetidos foram ignorados")}.` : ""));
    } catch (e) {
      if (e && e.status === 401) { endLocalSession(); return; }
      if (errBox) errBox.innerHTML = formErrorHtml(e);
      else toast(userErrorMessage(e), true);
      if (btn) { btn.disabled = false; btn.removeAttribute("aria-busy"); btn.textContent = "Salvar publicações"; }
    }
  });
  const pubPauseSeller = $("#pub-pause-seller", app);
  const pubPauseDate = $("#pub-pause-date", app);
  const pubPauseReason = $("#pub-pause-reason", app);
  const pauseSellerId = () => S.pubPauseSeller
    || (pubPauseSeller && pubPauseSeller.value) || "";
  if (pubPauseSeller) pubPauseSeller.addEventListener("change", () => {
    capturePubPauseDraft(pauseSellerId(), S.pubPauseDate || todaySP());
    S.pubPauseSeller = pubPauseSeller.value;
    renderKeepingFocus("#pub-pause-seller");
  });
  if (pubPauseDate) pubPauseDate.addEventListener("change", () => {
    capturePubPauseDraft(pauseSellerId(), S.pubPauseDate || todaySP());
    S.pubPauseDate = pubPauseDate.value || todaySP();
    renderKeepingFocus("#pub-pause-date");
  });
  if (pubPauseReason) pubPauseReason.addEventListener("input", () =>
    capturePubPauseDraft(pauseSellerId(), S.pubPauseDate || todaySP()));
  const pubPauseForm = $("#pub-pause-form", app);
  if (pubPauseForm) pubPauseForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const errBox = $("#pub-pause-error", pubPauseForm);
    const sellerId = ($("#pub-pause-seller", pubPauseForm) || {}).value || "";
    const date = ($("#pub-pause-date", pubPauseForm) || {}).value || todaySP();
    S.pubPauseSeller = sellerId; S.pubPauseDate = date;
    capturePubPauseDraft(sellerId, date);
    try {
      const r = await post("/api/publications/pause", {
        ...(sellerId === "__all__" ? { allSellers: true } : { sellerId }),
        date,
        reason: ($("#pub-pause-reason", pubPauseForm) || {}).value || ""
      });
      pubPauseDrafts.delete(pubDraftKey(sellerId, date));
      if (sellerId !== "__all__") S.pubDetailSeller = sellerId;
      await refresh(true);
      toast(r.message || "Dia pausado. A meta daquele dia não acumula.");
    } catch (e) {
      if (e && e.status === 401) { endLocalSession(); return; }
      if (errBox) errBox.innerHTML = formErrorHtml(e);
      else toast(userErrorMessage(e), true);
    }
  });
  const pubZeroSeller = $("#pub-zero-seller", app);
  if (pubZeroSeller) pubZeroSeller.addEventListener("change", () => {
    S.pubZeroSeller = pubZeroSeller.value;
    renderKeepingFocus("#pub-zero-seller");
  });
  const pubZeroForm = $("#pub-zero-form", app);
  if (pubZeroForm) pubZeroForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const sellerId = ($("#pub-zero-seller", pubZeroForm) || {}).value || "";
    const reason = ($("#pub-zero-reason", pubZeroForm) || {}).value || "";
    const sum = pubSummaryOf(sellerId);
    const name = sum ? sum.name : sellerName(sellerId);
    const amount = sum ? sum.balance : 0;
    if (!(amount > 0)) { toast("O saldo devedor dele já está zerado."); return; }
    confirmModal("Retirar saldo devedor",
      `Retirar ${fmtNum(amount)} de saldo devedor de ${name}? O saldo vai a zero e a meta de hoje recalcula na hora. Nenhum lançamento é apagado e fica registrado quem retirou.`,
      "Retirar saldo", async () => {
        const r = await post("/api/publications/balance-zero", { sellerId, reason });
        S.pubZeroSeller = sellerId;
        S.pubDetailSeller = sellerId;
        toast(r.message || "Saldo retirado.");
      });
  });
  const pubGoalForm = $("#pub-goal-form", app);
  if (pubGoalForm) pubGoalForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const errBox = $("#pub-goal-error", pubGoalForm);
    try {
      const r = await put("/api/publications/goal", {
        goal: Number(($("#pub-goal-team", pubGoalForm) || {}).value)
      });
      await refresh(true);
      toast(r.message || "Meta da equipe salva. Vale a partir de amanhã.");
    } catch (e) {
      if (e && e.status === 401) { endLocalSession(); return; }
      if (errBox) errBox.innerHTML = formErrorHtml(e);
      else toast(userErrorMessage(e), true);
    }
  });
  $$("[data-action='pub-goal-save'], [data-action='pub-goal-reset']", app).forEach((btn) => {
    btn.addEventListener("click", async () => {
      const sellerId = btn.dataset.id;
      const input = $(`[data-pub-goal-seller="${sellerId}"]`, app);
      btn.disabled = true;
      try {
        const r = await put("/api/publications/goal", {
          sellerId,
          goal: btn.dataset.action === "pub-goal-reset" ? null : Number(input && input.value)
        });
        await refresh(true);
        toast(r.message || "Meta salva. Vale a partir de amanhã.");
      } catch (e) {
        if (e && e.status === 401) { endLocalSession(); return; }
        toast(userErrorMessage(e), true);
        btn.disabled = false;
      }
    });
  });
  const payrollMonth = $("#payroll-month", app);
  if (payrollMonth) payrollMonth.addEventListener("change", () => {
    if (/^\d{4}-\d{2}$/.test(payrollMonth.value)) S.payrollMonth = payrollMonth.value;
    renderKeepingFocus("#payroll-month");
  });
}

/* ---------- Partida ---------- */
boot();
registerServiceWorker();
