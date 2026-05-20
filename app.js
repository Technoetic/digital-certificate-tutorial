// @MX:ANCHOR: 디지털 인증서 인터랙티브 튜토리얼 SoT
// @MX:REASON: 단일 진입점. 모든 챕터·시뮬레이션 로직이 여기 모인다. 임의 분리 금지.
// 외부 의존성 0. Web Crypto API와 표준 DOM만 사용한다.

// ---------- 유틸리티 ----------

const $ = (sel, root = document) => root.querySelector(sel);

function html(strings, ...values) {
  // @MX:NOTE: 태그드 템플릿 — 동적 값은 자동 escape, 신뢰된 마크업은 {raw:'...'}로 우회.
  let out = '';
  strings.forEach((s, i) => {
    out += s;
    if (i < values.length) {
      const v = values[i];
      if (v == null) return;
      if (typeof v === 'object' && 'raw' in v) out += v.raw;
      else out += escapeHtml(String(v));
    }
  });
  return out;
}
function escapeHtml(s) {
  return s.replace(/[&<>"']/g, c => ({
    '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'
  }[c]));
}
function buf2b64(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}
function buf2hex(buf, sep = '') {
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join(sep);
}
function truncMid(s, head = 16, tail = 8) {
  if (s.length <= head + tail + 3) return s;
  return s.slice(0, head) + '…' + s.slice(-tail);
}
const ICON = {
  lock: `<svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="4" y="10" width="16" height="11" rx="2" stroke="currentColor" stroke-width="2"/><path d="M8 10V7a4 4 0 1 1 8 0v3" stroke="currentColor" stroke-width="2"/></svg>`,
  check: `<svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M5 12l5 5 9-11" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  cross: `<svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"/></svg>`,
  pubKey:  `<svg viewBox="0 0 64 64" fill="none" aria-hidden="true"><circle cx="22" cy="32" r="10" stroke="currentColor" stroke-width="3"/><path d="M30 32h26M50 32v8M44 32v6" stroke="currentColor" stroke-width="3" stroke-linecap="round"/></svg>`,
  privKey: `<svg viewBox="0 0 64 64" fill="none" aria-hidden="true"><rect x="14" y="20" width="36" height="28" rx="4" stroke="currentColor" stroke-width="3"/><path d="M22 20v-4a10 10 0 1 1 20 0v4" stroke="currentColor" stroke-width="3"/><circle cx="32" cy="34" r="3" fill="currentColor"/></svg>`,
};

// ---------- CertificateSimulator (Web Crypto 래퍼) ----------

class CertificateSimulator {
  // @MX:ANCHOR: 모든 암호 연산의 단일 진입점. @MX:REASON: 알고리즘 파라미터 일관성 보장.
  static async checkAvailable() {
    return !!(globalThis.crypto && globalThis.crypto.subtle);
  }

  async generateKeyPair(modulusLength = 2048) {
    return crypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['sign', 'verify']
    );
  }
  async sign(privateKey, dataUtf8) {
    const enc = new TextEncoder().encode(dataUtf8);
    return crypto.subtle.sign('RSASSA-PKCS1-v1_5', privateKey, enc);
  }
  async verify(publicKey, dataUtf8, signatureBuf) {
    const enc = new TextEncoder().encode(dataUtf8);
    return crypto.subtle.verify('RSASSA-PKCS1-v1_5', publicKey, signatureBuf, enc);
  }
  async digestSha256(dataUtf8) {
    const enc = new TextEncoder().encode(dataUtf8);
    return crypto.subtle.digest('SHA-256', enc);
  }
  async exportPublicKeySpkiB64(publicKey) {
    const spki = await crypto.subtle.exportKey('spki', publicKey);
    return buf2b64(spki);
  }
  async fingerprint(spkiB64) {
    // SHA-256 첫 8바이트(16 hex) → 4x4 컬러 매트릭스 셀
    const bin = atob(spkiB64);
    const u8 = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
    const digest = await crypto.subtle.digest('SHA-256', u8);
    const bytes = new Uint8Array(digest).slice(0, 16);
    const cells = [];
    for (let i = 0; i < 16; i++) {
      const hue = Math.round((bytes[i] / 255) * 360);
      cells.push(`hsl(${hue} 75% 55%)`);
    }
    return { hex: [...bytes].map(b => b.toString(16).padStart(2, '0')).join(':'), cells };
  }
}

// ---------- CertChainVisualizer ----------

class CertChainVisualizer {
  constructor(rootEl) { this.rootEl = rootEl; }
  render(chain, opts = {}) {
    const states = opts.states ?? chain.map(() => 'idle');
    const parts = chain.map((node, idx) => {
      const isLast = idx === chain.length - 1;
      const state = states[idx];
      const icon = state === 'ok' ? ICON.check : state === 'bad' ? ICON.cross : ICON.lock;
      return html`
        <div class="t-chain-node" data-state="${state}" data-idx="${idx}">
          <span>${{ raw: icon }}</span>
          <span>
            <span class="t-chain-node-title">${node.name}</span><br />
            <span class="t-chain-node-sub">발급자: ${node.issuer}</span>
          </span>
          <span class="t-chain-node-sub">${truncMid(node.fingerprint, 6, 4)}</span>
        </div>
        ${isLast ? { raw: '' } : { raw: '<div class="t-chain-arrow">↓ 서명함</div>' }}
      `;
    });
    this.rootEl.innerHTML = `<div class="t-chain">${parts.join('')}</div>`;
  }
  setStates(states) {
    [...this.rootEl.querySelectorAll('.t-chain-node')].forEach((el, i) => {
      const s = states[i] ?? 'idle';
      el.dataset.state = s;
      const ic = el.querySelector('span');
      if (ic) {
        ic.innerHTML = s === 'ok' ? ICON.check : s === 'bad' ? ICON.cross : ICON.lock;
      }
    });
  }
}

// ---------- LockIconBrowser ----------

class LockIconBrowser {
  constructor(rootEl) { this.rootEl = rootEl; this._cert = null; }
  setSite(domain, cert) {
    this._cert = cert;
    this.rootEl.innerHTML = html`
      <div class="t-browser">
        <div class="t-browser-bar">
          <span class="t-browser-dots"><span></span><span></span><span></span></span>
          <button class="t-browser-url" type="button" id="t-lock-btn" aria-expanded="false">
            ${{ raw: ICON.lock }}
            <span>https://${domain}/</span>
          </button>
          <span></span>
        </div>
        <div class="t-browser-body">자물쇠 아이콘을 눌러 인증서를 확인하세요.</div>
        <div class="t-cert-panel" id="t-cert-panel">
          <dl>
            <dt>Subject (소유자)</dt><dd>${cert.subject}</dd>
            <dt>Issuer (발급자)</dt><dd>${cert.issuer}</dd>
            <dt>Serial</dt><dd>${cert.serial}</dd>
            <dt>Not Before</dt><dd>${cert.notBefore}</dd>
            <dt>Not After</dt><dd>${cert.notAfter}</dd>
            <dt>SAN (도메인)</dt><dd>${cert.san}</dd>
            <dt>Signature Alg</dt><dd>${cert.sigAlg}</dd>
            <dt>Public Key</dt><dd>${truncMid(cert.publicKeyB64, 24, 8)}</dd>
          </dl>
        </div>
      </div>
    `;
    const btn = this.rootEl.querySelector('#t-lock-btn');
    const panel = this.rootEl.querySelector('#t-cert-panel');
    btn.addEventListener('click', () => {
      const open = panel.classList.toggle('is-open');
      btn.setAttribute('aria-expanded', String(open));
    });
  }
}

// ---------- ProgressBar ----------

class ProgressBar {
  constructor(listEl, labelEl, total) {
    this.listEl = listEl; this.labelEl = labelEl; this.total = total;
    this.listEl.innerHTML = Array.from({ length: total }, () => '<li></li>').join('');
  }
  setActive(idx) {
    [...this.listEl.children].forEach((li, i) => {
      li.classList.toggle('is-done', i < idx);
      li.classList.toggle('is-active', i === idx);
    });
    this.labelEl.textContent = `${idx + 1} / ${this.total}`;
  }
}

// ---------- NavControls ----------

class NavControls {
  constructor(prevBtn, nextBtn, labelEl) {
    this.prevBtn = prevBtn; this.nextBtn = nextBtn; this.labelEl = labelEl;
  }
  setHandlers({ onPrev, onNext }) {
    this.prevBtn.addEventListener('click', onPrev);
    this.nextBtn.addEventListener('click', onNext);
  }
  update(idx, total, title) {
    this.prevBtn.disabled = idx <= 0;
    this.nextBtn.disabled = idx >= total - 1;
    this.labelEl.textContent = title;
    this.nextBtn.querySelector('span').textContent = idx >= total - 1 ? '완료' : '다음';
  }
}

// ---------- 챕터 데이터 ----------

const CHAPTERS = [
  { slug: 'why',     title: '왜 디지털 인증서가 필요한가', render: renderWhy },
  { slug: 'keypair', title: '공개키와 개인키 한 쌍',       render: renderKeypair },
  { slug: 'sign',    title: '디지털 서명 만들기',          render: renderSign },
  { slug: 'cert',    title: '인증서의 구성 (X.509)',       render: renderCert },
  { slug: 'ca',      title: 'CA와 신뢰의 뿌리',            render: renderCa },
  { slug: 'chain',   title: '체인 검증: 루트→중간→서버',   render: renderChain },
  { slug: 'lock',    title: 'HTTPS 자물쇠를 클릭해보세요', render: renderLock },
  { slug: 'expire',  title: '만료와 철회 (CRL/OCSP)',      render: renderExpire },
];

// ---------- 챕터 렌더러 (8개) ----------

function renderWhy(root, _sim) {
  root.innerHTML = html`
    <p class="t-eyebrow">챕터 1 · 동기</p>
    <h2>왜 디지털 인증서가 필요한가</h2>
    <p class="t-lead">눈으로 보고 도장을 찍는 대면 거래와 달리, 인터넷에서는 상대방이 진짜 그 회사인지, 메시지가 도중에 바뀌지 않았는지 알 길이 없습니다.</p>

    <div class="t-card">
      <h4>대중 앱 사례</h4>
      <p>은행 앱을 켜면 <strong>맨 위에 자물쇠</strong>가 보입니다. 은행이 "이 사이트는 진짜 우리 은행이다"를 증명하기 위해 디지털 인증서를 브라우저에 제출했기 때문입니다.</p>
      <p>한국의 <strong>공동인증서(구 공인인증서)</strong>는 거꾸로 <em>당신</em>이 본인임을 증명할 때 사용됩니다. 디지털 신분증·인감증명서와 같은 역할입니다.</p>
    </div>

    <h3>해보기 — 위조 시뮬레이션</h3>
    <p>아래 "메시지"를 친구가 보냈다고 가정합니다. 가운데에 누군가가 끼어들어 한 글자만 바꿉니다.</p>
    <div class="t-card">
      <label class="t-label" for="t-why-msg">친구가 보낸 메시지</label>
      <input class="t-input" id="t-why-msg" value="내일 오후 7시 강남역에서 보자!" />
      <div class="t-btn-row">
        <button class="t-btn" type="button" id="t-why-tamper">메시지 위조하기</button>
        <button class="t-btn" type="button" id="t-why-reset">원본 복원</button>
      </div>
      <p>받은 메시지: <strong id="t-why-out">내일 오후 7시 강남역에서 보자!</strong></p>
      <p class="t-callout">서명이 없으면 받는 사람은 위조를 알 길이 없습니다. 다음 챕터에서 서명을 만들어 봅니다.</p>
    </div>
  `;
  const ORIG = '내일 오후 7시 강남역에서 보자!';
  const out = $('#t-why-out', root);
  $('#t-why-tamper', root).addEventListener('click', () => {
    out.textContent = '내일 오후 7시 강남역에서 보지 마!';
  });
  $('#t-why-reset', root).addEventListener('click', () => {
    out.textContent = ORIG;
    $('#t-why-msg', root).value = ORIG;
  });
}

function renderKeypair(root, sim) {
  root.innerHTML = html`
    <p class="t-eyebrow">챕터 2 · 핵심 자료구조</p>
    <h2>공개키와 개인키 한 쌍</h2>
    <p class="t-lead">디지털 인증서의 심장은 <strong>한 쌍의 키</strong>입니다. 한쪽으로 잠그면 다른 쪽으로만 열리는 마법의 자물쇠라고 생각해 보세요.</p>

    <div class="t-keypair">
      <div class="t-key is-public">
        ${{ raw: ICON.pubKey }}
        <h5>공개키 (Public Key)</h5>
        <small>누구에게나 나눠줘도 됩니다.<br />이걸로 <em>검증</em>합니다.</small>
      </div>
      <div class="t-key is-private">
        ${{ raw: ICON.privKey }}
        <h5>개인키 (Private Key)</h5>
        <small>절대로 공개하면 안 됩니다.<br />이걸로 <em>서명</em>합니다.</small>
      </div>
    </div>

    <h3>해보기 — 진짜 키 한 쌍을 만들어 봅니다</h3>
    <div class="t-card">
      <label class="t-label" for="t-kp-len">키 길이 (modulus length)</label>
      <select class="t-input" id="t-kp-len">
        <option value="1024">1024 비트 (약함 · 빠름)</option>
        <option value="2048" selected>2048 비트 (현대 표준)</option>
        <option value="4096">4096 비트 (강함 · 느림)</option>
      </select>
      <div class="t-btn-row">
        <button class="t-btn t-btn-accent" type="button" id="t-kp-gen">키쌍 생성</button>
      </div>
      <div id="t-kp-out"></div>
    </div>

    <div class="t-callout">
      <h4>왜 비대칭인가</h4>
      <p>대칭키(같은 키로 잠그고 열기)는 키 자체를 안전하게 나누기가 어렵습니다. 비대칭키는 공개키를 모두에게 뿌려도 안전합니다 — 잠그는 키와 푸는 키가 다르기 때문입니다.</p>
    </div>
  `;

  const out = $('#t-kp-out', root);
  $('#t-kp-gen', root).addEventListener('click', async () => {
    out.innerHTML = '<p>생성 중…</p>';
    try {
      const len = Number($('#t-kp-len', root).value);
      const t0 = performance.now();
      const kp = await sim.generateKeyPair(len);
      const spkiB64 = await sim.exportPublicKeySpkiB64(kp.publicKey);
      const dt = Math.round(performance.now() - t0);
      window._KP = kp; window._KP_PUB_B64 = spkiB64;
      out.innerHTML = html`
        <p><span class="t-result is-ok">${{ raw: ICON.check }} ${len}비트 키 쌍 생성됨 · ${dt}ms</span></p>
        <p class="t-label">공개키 (SPKI, Base64)</p>
        <code class="t-code">${truncMid(spkiB64, 64, 32)}</code>
        <p class="t-label">개인키</p>
        <code class="t-code"><span class="c">(브라우저 메모리 안에만 보관됩니다 — 화면에 표시하지 않습니다)</span></code>
      `;
    } catch (e) {
      out.innerHTML = `<p><span class="t-result is-bad">${ICON.cross} 실패: ${escapeHtml(e.message)}</span></p>`;
    }
  });
}

function renderSign(root, sim) {
  root.innerHTML = html`
    <p class="t-eyebrow">챕터 3 · 디지털 서명</p>
    <h2>디지털 서명 만들기</h2>
    <p class="t-lead">개인키로 메시지를 "서명"하면, 누구든 공개키로 <strong>두 가지</strong>를 확인할 수 있습니다 — 보낸 사람이 맞는지, 메시지가 바뀌지 않았는지.</p>

    <div class="t-card">
      <label class="t-label" for="t-sg-msg">서명할 메시지</label>
      <textarea class="t-input" id="t-sg-msg" rows="3">계좌 110-123-456789로 1만원만 부탁해.</textarea>
      <div class="t-btn-row">
        <button class="t-btn t-btn-accent" type="button" id="t-sg-sign">개인키로 서명</button>
        <button class="t-btn" type="button" id="t-sg-verify" disabled>공개키로 검증</button>
        <button class="t-btn" type="button" id="t-sg-tamper" disabled>받은 메시지를 한 글자 바꾸기</button>
      </div>
      <div id="t-sg-out"></div>
    </div>

    <div class="t-callout">
      <h4>알고리즘 한 줄</h4>
      <p>서명 = <code>encrypt(privateKey, SHA-256(message))</code>. 즉, 먼저 메시지의 지문을 만들고 그 지문을 개인키로 "암호화"한 것이 서명입니다. 본 튜토리얼은 RSASSA-PKCS1-v1.5 + SHA-256을 사용합니다.</p>
    </div>
  `;

  let lastSig = null;
  let signedMsg = null;
  const out = $('#t-sg-out', root);
  const msgEl = $('#t-sg-msg', root);
  const btnSign = $('#t-sg-sign', root);
  const btnVerify = $('#t-sg-verify', root);
  const btnTamper = $('#t-sg-tamper', root);

  btnSign.addEventListener('click', async () => {
    if (!window._KP) {
      out.innerHTML = '<p class="t-callout">먼저 챕터 2에서 키쌍을 생성하세요.</p>';
      return;
    }
    out.innerHTML = '<p>서명 중…</p>';
    try {
      signedMsg = msgEl.value;
      const digest = await sim.digestSha256(signedMsg);
      lastSig = await sim.sign(window._KP.privateKey, signedMsg);
      btnVerify.disabled = false; btnTamper.disabled = false;
      out.innerHTML = html`
        <p class="t-label">메시지 지문 SHA-256 (16진수)</p>
        <code class="t-code">${buf2hex(digest, ':')}</code>
        <p class="t-label">서명 (Base64)</p>
        <code class="t-code">${truncMid(buf2b64(lastSig), 80, 32)}</code>
      `;
    } catch (e) {
      out.innerHTML = `<p><span class="t-result is-bad">${ICON.cross} ${escapeHtml(e.message)}</span></p>`;
    }
  });

  btnTamper.addEventListener('click', () => {
    msgEl.value = msgEl.value.replace(/1만원/, '10만원');
    out.insertAdjacentHTML('beforeend', '<p>받은 메시지를 위조했습니다 (1만원 → 10만원). 이제 검증을 눌러 보세요.</p>');
  });

  btnVerify.addEventListener('click', async () => {
    if (!lastSig) return;
    const ok = await sim.verify(window._KP.publicKey, msgEl.value, lastSig);
    const badge = ok
      ? `<span class="t-result is-ok">${ICON.check} 검증 성공 — 보낸 사람·내용 변조 없음</span>`
      : `<span class="t-result is-bad">${ICON.cross} 검증 실패 — 위조되었거나 다른 키로 서명됨</span>`;
    out.insertAdjacentHTML('beforeend', `<p>${badge}</p>`);
  });
}

function renderCert(root, _sim) {
  root.innerHTML = html`
    <p class="t-eyebrow">챕터 4 · X.509 인증서 구조</p>
    <h2>인증서 = 신원 + 공개키 + 발급자 서명</h2>
    <p class="t-lead">"디지털 인증서"는 결국 <strong>한 장의 표</strong>입니다. 표 안에는 누구의 키인지, 누가 보증했는지, 언제까지 유효한지가 적혀 있습니다.</p>

    <div class="t-card">
      <h4>표준 양식: X.509 (RFC 5280)</h4>
      <p>아래는 진짜 인증서의 필드입니다. 각 줄을 눌러 의미를 확인하세요.</p>
      <ul id="t-x509-list" style="list-style:none;padding:0;"></ul>
    </div>

    <div class="t-callout">
      <h4>핵심 통찰</h4>
      <p>인증서의 마지막 줄은 <strong>발급자의 서명</strong>입니다. 즉, 인증서 자체가 <em>서명된 데이터</em>입니다. 챕터 3의 서명 메커니즘을 그대로 사용합니다.</p>
    </div>
  `;

  const X509 = [
    ['Version', '3', '인증서 양식 버전 (대부분 v3)'],
    ['Serial Number', '0x6F:23:81:AC', '발급자 안에서 인증서 식별용 일련번호'],
    ['Signature Algorithm', 'sha256WithRSAEncryption', '발급자가 서명에 사용한 알고리즘'],
    ['Issuer', 'CN=DigiCert TLS RSA SHA256 2020 CA1', '발급자 (CA)'],
    ['Validity · Not Before', '2025-01-01', '효력 시작일'],
    ['Validity · Not After',  '2026-01-31', '효력 만료일'],
    ['Subject', 'CN=www.example.com', '인증서의 주인 (도메인 또는 사람·법인)'],
    ['Subject Public Key', 'RSA 2048 · 30 82 01 0A …', '주인의 공개키'],
    ['Extensions · SAN', 'DNS:www.example.com, DNS:example.com', '이 인증서가 유효한 추가 도메인'],
    ['Extensions · Key Usage', 'digitalSignature, keyEncipherment', '키의 사용 목적'],
    ['Certificate Signature', '4F 1B C2 … (발급자 개인키로 만든 서명)', '인증서 전체의 위·변조 방지 서명'],
  ];
  const list = $('#t-x509-list', root);
  list.innerHTML = X509.map((f, i) => html`
    <li style="border-top:1px solid var(--border);">
      <button class="t-btn t-btn-ghost" type="button" data-idx="${i}" style="width:100%;justify-content:space-between;border-radius:0;border:none;padding:12px 8px;">
        <span><strong>${f[0]}</strong>&nbsp;<code style="font-family:var(--font-mono);font-size:var(--fs-xs);color:var(--fg-muted);">${f[1]}</code></span>
        <span aria-hidden="true">＋</span>
      </button>
      <p data-desc="${i}" hidden style="margin:0 8px 12px;color:var(--fg-muted);font-size:var(--fs-sm);">${f[2]}</p>
    </li>
  `).join('');
  list.addEventListener('click', e => {
    const btn = e.target.closest('button[data-idx]');
    if (!btn) return;
    const p = list.querySelector(`[data-desc="${btn.dataset.idx}"]`);
    p.hidden = !p.hidden;
    btn.lastElementChild.textContent = p.hidden ? '＋' : '−';
  });
}

function renderCa(root, sim) {
  root.innerHTML = html`
    <p class="t-eyebrow">챕터 5 · 신뢰의 뿌리</p>
    <h2>CA — 누가 누구를 보증하는가</h2>
    <p class="t-lead"><strong>인증기관(CA, Certificate Authority)</strong>은 인증서에 도장을 찍어 주는 기관입니다. 운영체제·브라우저는 출고될 때부터 신뢰하는 "루트 CA" 명단을 가지고 있습니다.</p>

    <div class="t-card">
      <h4>한국 사례 — 공동인증서 발급기관 (raw 인용)</h4>
      <ul>
        <li>한국정보인증 (KICA) · 사인게이트</li>
        <li>코스콤 (KOSCOM) · 사인코리아</li>
        <li>금융결제원 (KFTC) · 예스사인</li>
        <li>한국전자인증 (KECA) · 크로스서트</li>
      </ul>
    </div>

    <div class="t-card">
      <h4>웹 사례 — 글로벌 루트 CA</h4>
      <p>브라우저가 신뢰하는 CA는 200개 안팎이며, 그중 잘 알려진 곳:</p>
      <ul>
        <li>DigiCert · GlobalSign · Sectigo</li>
        <li>Let’s Encrypt (ISRG) — 무료 자동 발급. ACME 프로토콜 사용.</li>
      </ul>
    </div>

    <h3>지문(fingerprint)으로 CA를 빠르게 식별하기</h3>
    <p>인증서 전체를 사람이 비교하긴 너무 길어서, 보통 <strong>해시 지문</strong>을 봅니다. 같은 키이면 같은 패턴이 나옵니다.</p>
    <div class="t-card">
      <div class="t-btn-row">
        <button class="t-btn t-btn-accent" type="button" id="t-ca-gen">두 CA의 지문 그리기</button>
      </div>
      <div id="t-ca-out"></div>
    </div>
  `;

  $('#t-ca-gen', root).addEventListener('click', async () => {
    const out = $('#t-ca-out', root);
    out.innerHTML = '<p>지문 계산 중…</p>';
    const [a, b] = await Promise.all([
      sim.fingerprint(buf2b64(new TextEncoder().encode('Root CA Alpha'))),
      sim.fingerprint(buf2b64(new TextEncoder().encode('Root CA Bravo'))),
    ]);
    out.innerHTML = html`
      <div class="t-card-row">
        <div>
          <p class="t-label">Root CA Alpha</p>
          <div class="t-fp" id="fpA"></div>
          <code class="t-code">${a.hex}</code>
        </div>
        <div>
          <p class="t-label">Root CA Bravo</p>
          <div class="t-fp" id="fpB"></div>
          <code class="t-code">${b.hex}</code>
        </div>
      </div>
    `;
    a.cells.forEach(c => $('#fpA', root).insertAdjacentHTML('beforeend', `<i style="background:${c}"></i>`));
    b.cells.forEach(c => $('#fpB', root).insertAdjacentHTML('beforeend', `<i style="background:${c}"></i>`));
  });
}

function renderChain(root, _sim) {
  root.innerHTML = html`
    <p class="t-eyebrow">챕터 6 · 체인 검증</p>
    <h2>루트 → 중간 → 서버 (트러스트 앵커까지 거슬러 올라가기)</h2>
    <p class="t-lead">한 인증서를 직접 신뢰하지 않아도 됩니다. <strong>발급자의 발급자의 …</strong>를 거슬러 올라가다가 OS·브라우저가 미리 신뢰하는 루트에 닿으면 통과입니다.</p>

    <div id="t-chain-root"></div>

    <div class="t-btn-row">
      <button class="t-btn t-btn-accent" type="button" id="t-chain-verify">단계별 검증 시작</button>
      <button class="t-btn" type="button" id="t-chain-break">중간 CA 인증서 위조</button>
      <button class="t-btn" type="button" id="t-chain-reset">초기화</button>
    </div>

    <div class="t-callout">
      <h4>왜 이렇게 복잡한가</h4>
      <p>루트 CA의 개인키는 비행기 격납고급 보안 시설에 잠겨 있어 자주 꺼낼 수 없습니다. 그래서 잠깐 꺼내 <strong>중간 CA</strong>를 발급하고, 일상의 인증서는 중간 CA가 발급합니다.</p>
    </div>
  `;

  const chain = [
    { name: 'Root CA — ISRG Root X1', issuer: '자기 자신 (self-signed)', fingerprint: '96BCEC06264976F37460779A...' },
    { name: 'Intermediate CA — R3',  issuer: 'ISRG Root X1',           fingerprint: '67ADD1166B020AE61B8F5FC9...' },
    { name: '서버 인증서 — www.example.com', issuer: 'R3', fingerprint: 'E4C99C8C7EAA1F37CB39E1AE...' },
  ];
  const viz = new CertChainVisualizer($('#t-chain-root', root));
  viz.render(chain);

  let tampered = false;

  $('#t-chain-verify', root).addEventListener('click', async () => {
    const states = ['idle', 'idle', 'idle'];
    viz.setStates(states);
    for (let i = 0; i < chain.length; i++) {
      await new Promise(r => setTimeout(r, 450));
      if (tampered && i === 1) {
        states[i] = 'bad';
        viz.setStates(states);
        await new Promise(r => setTimeout(r, 300));
        // 이후 단계는 검증 불가
        states[i + 1] = 'bad';
        viz.setStates(states);
        return;
      }
      states[i] = 'ok';
      viz.setStates(states);
    }
  });

  $('#t-chain-break', root).addEventListener('click', () => {
    tampered = true;
    chain[1].fingerprint = 'FFFFFFFF (위조됨!)';
    viz.render(chain, { states: ['idle', 'idle', 'idle'] });
  });
  $('#t-chain-reset', root).addEventListener('click', () => {
    tampered = false;
    chain[1].fingerprint = '67ADD1166B020AE61B8F5FC9...';
    viz.render(chain);
  });
}

function renderLock(root, _sim) {
  root.innerHTML = html`
    <p class="t-eyebrow">챕터 7 · 일상에서 만나는 인증서</p>
    <h2>HTTPS 자물쇠를 직접 눌러보세요</h2>
    <p class="t-lead">브라우저 주소창의 자물쇠는 단순한 그림이 아니라, 방금 배운 모든 것이 검증되었다는 <strong>시각 신호</strong>입니다.</p>

    <div id="t-lock-root"></div>

    <div class="t-callout">
      <h4>실제 브라우저에서</h4>
      <p>크롬·사파리·엣지 어느 브라우저든 주소창 자물쇠를 누르면 "이 연결은 안전합니다 → 인증서 보기"가 나옵니다. 거기서 보이는 항목들이 챕터 4의 X.509 필드입니다.</p>
    </div>
  `;
  const browser = new LockIconBrowser($('#t-lock-root', root));
  browser.setSite('www.example.com', {
    subject: 'CN=www.example.com, O=Example Inc., C=KR',
    issuer:  'CN=R3, O=Let’s Encrypt, C=US',
    serial:  '03:5F:8C:21:E7:9A:0B:14',
    notBefore: '2025-12-01',
    notAfter:  '2026-03-01',
    san: 'DNS:www.example.com, DNS:example.com',
    sigAlg: 'sha256WithRSAEncryption',
    publicKeyB64: 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuG7…N+R8fT5xQIDAQAB',
  });
}

function renderExpire(root, _sim) {
  root.innerHTML = html`
    <p class="t-eyebrow">챕터 8 · 만료와 철회</p>
    <h2>인증서에도 유통기한이 있다</h2>
    <p class="t-lead">모든 인증서에는 <strong>Not Before / Not After</strong>가 있습니다. 만료된 인증서는 브라우저가 거부하고 빨간 경고를 띄웁니다. 만료 전에도 개인키가 유출되면 <strong>철회(revoke)</strong>해야 합니다.</p>

    <div class="t-card">
      <label class="t-label" for="t-ex-slider">오늘 날짜 (시뮬레이션)</label>
      <input type="range" class="t-input" id="t-ex-slider" min="0" max="120" value="60" />
      <p>현재 시뮬레이션 날짜: <strong id="t-ex-now">2026-03-01</strong></p>
      <p>인증서 유효기간: <code>2026-01-01 ~ 2026-04-01</code></p>
      <p id="t-ex-status"></p>
    </div>

    <div class="t-card">
      <h4>철회 확인 프로토콜</h4>
      <ul>
        <li><strong>CRL (Certificate Revocation List)</strong> — 발급자가 철회된 인증서 일련번호를 모아 공개. 클라이언트가 다운로드해 비교.</li>
        <li><strong>OCSP (Online Certificate Status Protocol)</strong> — 인증서 하나를 실시간으로 묻고 OK/REVOKED 응답을 받음.</li>
        <li><strong>OCSP Stapling</strong> — 서버가 미리 받아둔 OCSP 응답을 TLS 핸드셰이크에 끼워 보냄 (개인정보·지연 개선).</li>
      </ul>
    </div>

    <div class="t-callout">
      <h4>왜 짧게 발급하는가</h4>
      <p>Let’s Encrypt는 기본 <strong>90일</strong>짜리 인증서를 발급합니다. 짧을수록 키 유출 피해 창이 작아지고, 자동 갱신을 강제할 수 있어 운영 실수가 줄어듭니다.</p>
    </div>

    <p style="text-align:center;margin-top:var(--space-5);">
      <span class="t-result is-ok">${{ raw: ICON.check }} 튜토리얼 완주!</span>
    </p>
  `;

  // @MX:NOTE: 시뮬레이션 — 슬라이더 0~120일 = 2026-01-01에서 +N일.
  const start = new Date('2026-01-01').getTime();
  const notBefore = start;
  const notAfter = new Date('2026-04-01').getTime();
  const slider = $('#t-ex-slider', root);
  const nowEl = $('#t-ex-now', root);
  const stEl = $('#t-ex-status', root);
  function fmt(t) {
    const d = new Date(t);
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  }
  function update() {
    const days = Number(slider.value);
    const t = start + days * 86400000;
    nowEl.textContent = fmt(t);
    let badge;
    if (t < notBefore) badge = `<span class="t-result is-bad">${ICON.cross} 아직 효력 없음 (Not Before 이전)</span>`;
    else if (t > notAfter) badge = `<span class="t-result is-bad">${ICON.cross} 만료됨 — 브라우저가 차단합니다</span>`;
    else badge = `<span class="t-result is-ok">${ICON.check} 유효 — 통과</span>`;
    stEl.innerHTML = badge;
  }
  slider.addEventListener('input', update);
  update();
}

// ---------- ChapterRouter ----------

class ChapterRouter {
  constructor(rootEl, chapters, sim, hooks) {
    this.rootEl = rootEl; this.chapters = chapters; this.sim = sim; this.hooks = hooks;
    this.idx = 0;
  }
  goTo(idx, { pushHash = true } = {}) {
    const total = this.chapters.length;
    this.idx = Math.max(0, Math.min(total - 1, idx));
    const ch = this.chapters[this.idx];
    this.rootEl.innerHTML = '';
    ch.render(this.rootEl, this.sim);
    this.rootEl.focus({ preventScroll: true });
    if (pushHash) history.replaceState(null, '', `#${ch.slug}`);
    this.hooks.onChange(this.idx, ch);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }
  next() { this.goTo(this.idx + 1); }
  prev() { this.goTo(this.idx - 1); }
  fromHash() {
    const slug = location.hash.replace('#', '');
    const i = this.chapters.findIndex(c => c.slug === slug);
    return i >= 0 ? i : 0;
  }
}

// ---------- TutorialApp ----------

class TutorialApp {
  constructor(root) {
    this.root = root;
    this.sim = new CertificateSimulator();
    this.progress = null;
    this.nav = null;
    this.router = null;
  }
  async init() {
    const ok = await CertificateSimulator.checkAvailable();
    if (!ok) {
      this.root.innerHTML = '<p style="padding:24px;color:var(--error);">이 브라우저는 Web Crypto API를 지원하지 않습니다. 최신 Chrome/Safari/Firefox/Edge에서 열어 주세요.</p>';
      throw new Error('No Web Crypto');
    }
    this.progress = new ProgressBar($('#t-progress-list'), $('#t-progress-label'), CHAPTERS.length);
    this.nav = new NavControls($('#t-prev'), $('#t-next'), $('#t-chapter-label'));
    this.router = new ChapterRouter(
      $('#t-chapter-root'),
      CHAPTERS,
      this.sim,
      { onChange: (i, ch) => {
          this.progress.setActive(i);
          this.nav.update(i, CHAPTERS.length, ch.title);
          $('.t-progress').setAttribute('aria-valuenow', String(i + 1));
        }
      }
    );
  }
  start() {
    this.nav.setHandlers({
      onPrev: () => this.router.prev(),
      onNext: () => this.router.next(),
    });
    window.addEventListener('hashchange', () => this.router.goTo(this.router.fromHash(), { pushHash: false }));
    document.addEventListener('keydown', e => {
      if (e.target && /input|textarea|select/i.test(e.target.tagName)) return;
      if (e.key === 'ArrowRight') this.router.next();
      else if (e.key === 'ArrowLeft') this.router.prev();
    });
    this.router.goTo(this.router.fromHash(), { pushHash: false });
  }
}

// ---------- bootstrap ----------

(async () => {
  const app = new TutorialApp(document.body);
  try {
    await app.init();
    app.start();
  } catch (e) {
    console.error(e);
  }
})();
