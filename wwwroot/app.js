const $ = id => document.getElementById(id);
const SEV_ORDER = ['CRITICAL','HIGH','MEDIUM','LOW'];

const SEV_COLOR = {
  CRITICAL: 'danger',
  HIGH:     'danger',
  MEDIUM:   'warning',
  LOW:      'info',
};


// Диапазоны индекса защищённости согласно методологии
function getIndexLevel(index) {
  if (index === 100) return { circle: 'good',   cls: 'text-success', label: 'Нет уязвимостей',    desc: 'Система полностью защищена — нарушений не обнаружено' };
  if (index >= 90)   return { circle: 'good',   cls: 'text-success', label: 'Низкий риск',        desc: 'Обнаружены проблемы уровня LOW (90–99)' };
  if (index >= 70)   return { circle: 'medium', cls: 'text-warning',  label: 'Средний риск',       desc: 'Присутствуют угрозы уровня MEDIUM (70–89)' };
  if (index >= 50)   return { circle: 'high',   cls: 'text-orange',  label: 'Высокий риск',       desc: 'Выявлены уязвимости уровня HIGH (50–69)' };
  if (index > 0)     return { circle: 'bad',    cls: 'text-danger',  label: 'Критический риск',   desc: 'Обнаружены угрозы уровня CRITICAL или накоплено много проблем (0–49)' };
  return               { circle: 'bad',    cls: 'text-danger',  label: 'Максимальный риск',  desc: 'Суммарный штраф S ≥ 100 — наихудший возможный результат (0)' };
}

$('connectForm').addEventListener('submit', async e => {
  e.preventDefault();

  const cs = [
    `Host=${$('host').value.trim()}`,
    `Port=${$('port').value.trim()}`,
    `Database=${$('db').value.trim()}`,
    `Username=${$('user').value.trim()}`,
    `Password=${$('pass').value}`,
  ].join(';');

  show('loader');
  hide('welcome', 'report', 'errorBox');
  $('runBtn').disabled = true;
  $('runBtn').innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Анализ…';

  try {
    const res  = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ connectionString: cs }),
    });
    const data = await res.json();

    if (!res.ok) {
      showError(data.error || 'Неизвестная ошибка сервера');
      return;
    }

    renderStats(data.stats);
    renderDbObjects(data.dbObjects);
    renderReport(data.issues, data.securityIndex, data.penaltyScore, data.countsBySeverity);

  } catch (err) {
    showError('Не удалось связаться с сервером. Убедитесь, что сервер запущен (dotnet run).');
  } finally {
    hide('loader');
    $('runBtn').disabled = false;
    $('runBtn').innerHTML = '<i class="bi bi-play-fill me-1"></i>Запустить анализ';
  }
});

function renderStats(stats) {
  $('sPolicies').textContent = stats.policies;
  $('sTables').textContent   = stats.tables;
  $('sRoles').textContent    = stats.roles;
  $('statsCard').classList.remove('d-none');
}

function renderDbObjects(obj) {
  if (!obj) return;
  const card = $('dbObjectsCard');
  card.classList.remove('d-none');

  // --- Таблицы ---
  const tbl = $('dbTablesBody');
  tbl.innerHTML = '';
  for (const t of obj.tables) {
    const rlsBadge   = t.rlsEnabled ? '<span class="badge bg-success">Вкл</span>'  : '<span class="badge bg-secondary">Выкл</span>';
    const forceBadge = t.rlsForced  ? '<span class="badge bg-warning text-dark">Force</span>' : '—';
    tbl.insertAdjacentHTML('beforeend', `
      <tr>
        <td><code>${escHtml(t.schema)}</code></td>
        <td class="fw-semibold">${escHtml(t.table)}</td>
        <td class="text-center">${rlsBadge}</td>
        <td class="text-center">${forceBadge}</td>
        <td class="text-muted">${escHtml(t.owner)}</td>
      </tr>`);
  }

  // --- Политики ---
  const pol = $('dbPoliciesBody');
  pol.innerHTML = '';
  for (const p of obj.policies) {
    const typeBadge = p.permissive
      ? '<span class="badge bg-primary">PERMISSIVE</span>'
      : '<span class="badge bg-dark">RESTRICTIVE</span>';
    const roles = (p.roles || []).join(', ') || 'public';
    const checkMark = v => v ? '✓' : '—';
    pol.insertAdjacentHTML('beforeend', `
      <tr>
        <td><code class="small">${escHtml(p.table)}</code></td>
        <td class="fw-semibold">${escHtml(p.policy)}</td>
        <td class="text-center"><code>${escHtml(p.command)}</code></td>
        <td class="text-center">${typeBadge}</td>
        <td class="text-muted small">${escHtml(roles)}</td>
        <td class="text-center text-muted">${checkMark(p.hasUsing)}</td>
        <td class="text-center text-muted">${checkMark(p.hasCheck)}</td>
      </tr>`);
  }

  // --- Роли ---
  const rol = $('dbRolesBody');
  rol.innerHTML = '';
  for (const r of obj.roles) {
    const flag = (v, label, cls) => v ? `<span class="badge ${cls} me-1">${label}</span>` : '';
    const flags = [
      flag(r.superuser,  'SUPERUSER',  'bg-danger'),
      flag(r.bypassRls,  'BYPASSRLS',  'bg-danger'),
      flag(r.createRole, 'CREATEROLE', 'bg-warning text-dark'),
    ].filter(Boolean).join('') || '<span class="text-muted">—</span>';
    const members = (r.memberOf || []).filter(m => m).join(', ') || '—';
    rol.insertAdjacentHTML('beforeend', `
      <tr>
        <td class="fw-semibold">${escHtml(r.name)}</td>
        <td>${flags}</td>
        <td class="text-muted small">${escHtml(members)}</td>
      </tr>`);
  }
}

function renderReport(issues, securityIndex, penaltyScore, countsBySeverity) {
  // Итоговые бейджи
  const counts = {};
  for (const sev of SEV_ORDER) counts[sev] = countsBySeverity ? (countsBySeverity[sev] || 0) : 0;

  const sumEl = $('summaryBadges');
  if (issues.length === 0) {
    sumEl.innerHTML = '<span class="badge bg-success fs-6">Проблем не найдено</span>';
  } else {
    sumEl.innerHTML = SEV_ORDER
      .filter(s => counts[s] > 0)
      .map(s => {
        const c  = SEV_COLOR[s];
        const cl = s === 'MEDIUM' ? `bg-${c} text-dark` : `bg-${c}`;
        return `<span class="badge ${cl} fs-6">${s}: ${counts[s]}</span>`;
      }).join('');
  }

  // Индекс защищённости
  renderSecurityIndex(securityIndex ?? 100, penaltyScore ?? 0, counts);

  // Список проблем, сгруппированных по уровню
  const listEl = $('issueList');
  listEl.innerHTML = '';

  const grouped = {};
  for (const i of issues) (grouped[i.severity] = grouped[i.severity] || []).push(i);

  for (const sev of SEV_ORDER) {
    const group = grouped[sev];
    if (!group) continue;

    const col     = SEV_COLOR[sev];
    const titleCl = sev === 'MEDIUM' ? 'text-warning' : `text-${col}`;

    const wrapper = document.createElement('div');
    wrapper.innerHTML = `<div class="severity-title ${titleCl}">${sev} — ${group.length} проблем(а)</div>`;

    for (const issue of group) {
      const card = document.createElement('div');
      card.className = `card shadow-sm issue-card ${issue.severity}`;

      const meta = [
        issue.policyName ? `<span class="badge bg-light text-dark border me-1">policy: ${issue.policyName}</span>` : '',
        issue.roleName   ? `<span class="badge bg-light text-dark border me-1">role: ${issue.roleName}</span>`   : '',
      ].filter(Boolean).join('');

      const tableLabel = issue.tableName
        ? `<code class="small text-muted">${escHtml(issue.tableName)}</code>`
        : '';

      const sourceLabel = issue.sourceFile
        ? `<div class="small text-muted mt-1"><i class="bi bi-database me-1"></i>Источник: <code>${escHtml(issue.sourceFile)}</code></div>`
        : '';

      card.innerHTML = `
        <div class="card-body py-2 px-3">
          <div class="d-flex justify-content-between align-items-start mb-1">
            <span class="issue-rule">${escHtml(issue.rule)}</span>
            ${tableLabel}
          </div>
          ${meta ? `<div class="mb-1">${meta}</div>` : ''}
          <div class="mb-1">${escHtml(issue.message)}</div>
          ${issue.detail ? `<div class="detail-box">${escHtml(issue.detail)}</div>` : ''}
          ${sourceLabel}
        </div>`;
      wrapper.appendChild(card);
    }
    listEl.appendChild(wrapper);
  }

  show('report');
}

function renderSecurityIndex(index, penalty, counts) {
  const level = getIndexLevel(index);

  // Числовая оценка и круг
  $('secIndexValue').textContent    = index;
  $('secIndexFraction').textContent = `${index} / 100`;
  $('secIndexCircle').className     = `security-index-circle ${level.circle}`;

  // Уровень и описание диапазона
  const levelEl = $('secIndexLevel');
  levelEl.textContent = level.label;
  levelEl.className   = `fw-bold fs-5 ${level.cls}`;
  $('secIndexDesc').textContent = level.desc;

  // Прогресс-бар
  const bar = $('secIndexBar');
  bar.style.width = index + '%';
  bar.className = `progress-bar ${index >= 90 ? 'bg-success' : index >= 70 ? 'bg-warning' : index >= 50 ? 'bg-orange' : 'bg-danger'}`;

  // Рекомендации «Требуется:»
  const recs = [];
  if (counts.CRITICAL > 0)
    recs.push(`Немедленно устранить ${counts.CRITICAL} критических угроз — возможна прямая утечка данных`);
  if (counts.HIGH > 0)
    recs.push(`Исправить ${counts.HIGH} высокоприоритетных уязвимостей (прямой доступ или обход RLS)`);
  if (counts.MEDIUM > 0)
    recs.push(`Проверить ${counts.MEDIUM} проблем среднего риска (неполное покрытие политиками)`);
  if (counts.LOW > 0)
    recs.push(`Рассмотреть ${counts.LOW} замечаний низкого риска (явная фиксация поведения по умолчанию)`);

  const recsEl = $('secIndexRecs');
  if (recs.length === 0) {
    recsEl.innerHTML = '<span class="badge bg-success"><i class="bi bi-check-circle me-1"></i>Система полностью соответствует требованиям безопасности RLS</span>';
  } else {
    recsEl.innerHTML =
      '<div class="small fw-semibold text-muted mb-1">Требуется:</div>' +
      recs.map(r => `<div class="rec-item"><i class="bi bi-arrow-right-circle me-1"></i>${r}</div>`).join('');
  }
}

function showError(msg) {
  $('errorMsg').textContent = msg;
  show('errorBox');
}

function show(...ids) { for (const id of ids) $(id)?.classList.remove('d-none'); }
function hide(...ids) { for (const id of ids) $(id)?.classList.add('d-none'); }
function escHtml(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}
