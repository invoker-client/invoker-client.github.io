(() => {
  const THEME_KEY = "invoker_web_theme";
  const USERS_KEY = "invoker_web_users";
  const SESSION_KEY = "invoker_web_session";
  const HWID_KEY = "invoker_web_device_hwid";
  const TRIAL_HWIDS_KEY = "invoker_web_trial_hwids";
  const REDEEMED_KEYS_KEY = "invoker_web_redeemed_keys";

  const MAX_ACCOUNTS_PER_HWID = 2;
  const PROMO_CODE = "NEW2027YEAR";
  const PROMO_DISCOUNT = 0.10;
  const TRIAL_DURATION_MS = 4 * 60 * 60 * 1000; // 4 hours

  const PRODUCTS = {
    "3d": {
      id: "3d",
      planNum: 1,
      name: "Invoker Client 3 Days",
      rub: 60,
      usd: 0.73,
      days: 3,
      isHwidReset: false,
      desc: "Идеально для первых тестов!",
    },
    "14d": {
      id: "14d",
      planNum: 2,
      name: "Invoker Client 14 Days",
      rub: 100,
      usd: 1.22,
      days: 14,
      isHwidReset: false,
      desc: "14 дней полного доступа",
    },
    "31d": {
      id: "31d",
      planNum: 3,
      name: "Invoker Client 31 Days",
      rub: 250,
      usd: 3.05,
      days: 31,
      isHwidReset: false,
      desc: "31 день полного доступа",
    },
    "180d": {
      id: "180d",
      planNum: 4,
      name: "Invoker Client 180 Days",
      rub: 750,
      usd: 9.15,
      days: 180,
      isHwidReset: false,
      desc: "180 дней полного доступа",
    },
    hwid: {
      id: "hwid",
      planNum: 5,
      name: "Сброс ХВИД",
      rub: 250,
      usd: 3.05,
      days: 0,
      isHwidReset: true,
      desc: "Сброс привязки HWID на аккаунте",
    },
  };

  // =========================================================================
  // Shared Deterministic Key Codec (100% identical to C# InvokerLoader!)
  // Format: xxxxxxxx-xxxxxxxx (lowercase letters + digits mixed randomly)
  // =========================================================================
  const KEY_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz";
  const KEY_SECRET = "invoker#2027!key$v1";

  function fnvMix32(str) {
    let h = 2166136261 >>> 0;
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i) & 0xff;
      h = Math.imul(h, 16777619) >>> 0;
    }
    h ^= h >>> 16;
    h = Math.imul(h, 0x85ebca6b) >>> 0;
    h ^= h >>> 13;
    h = Math.imul(h, 0xc2b2ae35) >>> 0;
    h ^= h >>> 16;
    return h >>> 0;
  }

  function toBase36Fixed3(val) {
    const n = (val >>> 0) % 46656; // 36^3
    const d2 = Math.floor(n / 1296);
    const d1 = Math.floor((n % 1296) / 36);
    const d0 = n % 36;
    return KEY_ALPHABET[d2] + KEY_ALPHABET[d1] + KEY_ALPHABET[d0];
  }

  function computeKeySignature(payload10) {
    const h1 = fnvMix32(payload10 + ":a:" + KEY_SECRET);
    const h2 = fnvMix32(KEY_SECRET + ":b:" + payload10);
    return toBase36Fixed3(h1) + toBase36Fixed3(h2);
  }

  function generateLicenseKey(productId) {
    const prod = PRODUCTS[productId];
    if (!prod) throw new Error("Unknown product");
    const planNum = prod.planNum;

    for (let attempt = 0; attempt < 64; attempt++) {
      let nonce = "";
      const rnd = new Uint8Array(9);
      if (window.crypto && window.crypto.getRandomValues) {
        window.crypto.getRandomValues(rnd);
      } else {
        for (let i = 0; i < 9; i++) rnd[i] = Math.floor(Math.random() * 256);
      }
      for (let i = 0; i < 9; i++) {
        nonce += KEY_ALPHABET[rnd[i] % 36];
      }

      const v0 = KEY_ALPHABET.indexOf(nonce[0]);
      const v3 = KEY_ALPHABET.indexOf(nonce[3]);
      const v7 = KEY_ALPHABET.indexOf(nonce[7]);
      const mask = (v0 * 7 + v3 * 13 + v7 * 5 + 11) % 36;
      const encodedPlanChar = KEY_ALPHABET[(planNum + mask) % 36];

      const payload10 = nonce + encodedPlanChar;
      const raw16 = payload10 + computeKeySignature(payload10);
      const left = raw16.slice(0, 8);
      const right = raw16.slice(8, 16);

      // Ensure both halves contain mixed lowercase letters AND digits
      if (/[a-z]/.test(left) && /[0-9]/.test(left) && /[a-z]/.test(right) && /[0-9]/.test(right)) {
        return `${left}-${right}`;
      }
    }
    return "inv7k2m9-p4r8x3q1";
  }

  function verifyLicenseKey(rawInput) {
    const clean = String(rawInput || "").trim().toLowerCase();
    if (!/^[a-z0-9]{8}-[a-z0-9]{8}$/.test(clean)) {
      return { valid: false, error: "Неверный формат ключа (нужен xxxxxxxx-xxxxxxxx)" };
    }
    const raw16 = clean.replace("-", "");
    const payload10 = raw16.slice(0, 10);
    const sig6 = raw16.slice(10, 16);
    if (computeKeySignature(payload10) !== sig6) {
      return { valid: false, error: "Ключ недействителен — проверьте правильность ввода" };
    }

    const v0 = KEY_ALPHABET.indexOf(payload10[0]);
    const v3 = KEY_ALPHABET.indexOf(payload10[3]);
    const v7 = KEY_ALPHABET.indexOf(payload10[7]);
    const v9 = KEY_ALPHABET.indexOf(payload10[9]);
    const mask = (v0 * 7 + v3 * 13 + v7 * 5 + 11) % 36;
    const planNum = ((v9 - mask) % 36 + 36) % 36;

    const matched = Object.values(PRODUCTS).find((p) => p.planNum === planNum);
    if (!matched) {
      return { valid: false, error: "Ключ повреждён или не поддерживается" };
    }
    return { valid: true, key: clean, product: matched };
  }

  // =========================================================================
  // Persistent Device HWID (for Browser Anti-Abuse Trial & Reg Cap)
  // =========================================================================
  function getDeviceHwid() {
    let saved = localStorage.getItem(HWID_KEY);
    if (saved && /^INV-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/.test(saved)) {
      return saved;
    }
    // Derive stable hardware-ish browser seed + persisted token
    const seed = [
      navigator.userAgent || "",
      navigator.platform || "",
      navigator.language || "",
      String(navigator.hardwareConcurrency || 4),
      String(screen.width || 1920) + "x" + String(screen.height || 1080),
      String(screen.colorDepth || 24),
      Intl.DateTimeFormat().resolvedOptions().timeZone || "",
    ].join("|");

    const h1 = fnvMix32(seed + ":hwid1").toString(16).toUpperCase().padStart(8, "0");
    const h2 = fnvMix32(seed + ":hwid2").toString(16).toUpperCase().padStart(8, "0");
    const hex12 = (h1 + h2).slice(0, 12);
    saved = `INV-${hex12.slice(0, 4)}-${hex12.slice(4, 8)}-${hex12.slice(8, 12)}`;
    localStorage.setItem(HWID_KEY, saved);
    return saved;
  }

  function loadJsonArray(key) {
    try {
      const parsed = JSON.parse(localStorage.getItem(key) || "[]");
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  function saveJsonArray(key, arr) {
    localStorage.setItem(key, JSON.stringify(arr));
  }

  function isTrialUsedForHwid(hwid) {
    return loadJsonArray(TRIAL_HWIDS_KEY).includes(hwid);
  }

  function markTrialUsedForHwid(hwid) {
    const list = loadJsonArray(TRIAL_HWIDS_KEY);
    if (!list.includes(hwid)) {
      list.push(hwid);
      saveJsonArray(TRIAL_HWIDS_KEY, list);
    }
  }

  function isKeyRedeemed(key) {
    return loadJsonArray(REDEEMED_KEYS_KEY).includes(key);
  }

  function markKeyRedeemed(key) {
    const list = loadJsonArray(REDEEMED_KEYS_KEY);
    if (!list.includes(key)) {
      list.push(key);
      saveJsonArray(REDEEMED_KEYS_KEY, list);
    }
  }

  // =========================================================================
  // DOM References
  // =========================================================================
  const navButtons = document.querySelectorAll(".nav-link");
  const sections = {
    about: document.getElementById("tab-about"),
    pricing: document.getElementById("tab-pricing"),
    security: document.getElementById("tab-security"),
    play: document.getElementById("tab-play"),
    account: document.getElementById("tab-account"),
  };

  const themeToggle = document.getElementById("themeToggle");
  const headerAuthBtn = document.getElementById("headerAuthBtn");
  const headerUserBtn = document.getElementById("headerUserBtn");
  const headerUserAvatar = document.getElementById("headerUserAvatar");
  const headerUserName = document.getElementById("headerUserName");

  const authModal = document.getElementById("authModal");
  const modalCloseBtn = document.getElementById("modalCloseBtn");
  const modalTabs = document.getElementById("modalTabs");
  const modalSubtitle = document.getElementById("modalSubtitle");
  const regLimitNote = document.getElementById("regLimitNote");
  const modalAuthForm = document.getElementById("modalAuthForm");
  const modalUsername = document.getElementById("modalUsername");
  const modalPassword = document.getElementById("modalPassword");
  const modalMsg = document.getElementById("modalMsg");
  const modalSubmitBtn = document.getElementById("modalSubmitBtn");

  // Pricing & Trial
  const currencySwitch = document.getElementById("currencySwitch");
  const copyPromoBtn = document.getElementById("copyPromoBtn");
  const copyPromoLabel = document.getElementById("copyPromoLabel");
  const pricingHwidText = document.getElementById("pricingHwidText");
  const pricingTrialState = document.getElementById("pricingTrialState");
  const claimTrialBtn = document.getElementById("claimTrialBtn");
  const claimTrialBtnText = document.getElementById("claimTrialBtnText");
  const trialInlineMsg = document.getElementById("trialInlineMsg");

  // Checkout Modal
  const checkoutModal = document.getElementById("checkoutModal");
  const checkoutCloseBtn = document.getElementById("checkoutCloseBtn");
  const checkoutFormStep = document.getElementById("checkoutFormStep");
  const checkoutSuccessStep = document.getElementById("checkoutSuccessStep");
  const checkoutTitle = document.getElementById("checkoutTitle");
  const checkoutAccountName = document.getElementById("checkoutAccountName");
  const promoCodeInput = document.getElementById("promoCodeInput");
  const applyPromoBtn = document.getElementById("applyPromoBtn");
  const promoFeedbackMsg = document.getElementById("promoFeedbackMsg");
  const payMethods = document.getElementById("payMethods");
  const payPanelSbp = document.getElementById("payPanelSbp");
  const payPanelCard = document.getElementById("payPanelCard");
  const sbpBanks = document.getElementById("sbpBanks");
  const summaryBasePrice = document.getElementById("summaryBasePrice");
  const summaryDiscountRow = document.getElementById("summaryDiscountRow");
  const summaryDiscountVal = document.getElementById("summaryDiscountVal");
  const summaryFinalPrice = document.getElementById("summaryFinalPrice");
  const confirmPayBtn = document.getElementById("confirmPayBtn");
  const confirmPayBtnText = document.getElementById("confirmPayBtnText");
  const issuedKeyProduct = document.getElementById("issuedKeyProduct");
  const issuedKeyValue = document.getElementById("issuedKeyValue");
  const copyIssuedKeyBtn = document.getElementById("copyIssuedKeyBtn");
  const activateIssuedNowBtn = document.getElementById("activateIssuedNowBtn");
  const goToAccountAfterKeyBtn = document.getElementById("goToAccountAfterKeyBtn");

  // Account
  const accountGuest = document.getElementById("accountGuest");
  const accountDashboard = document.getElementById("accountDashboard");
  const accountRegisterBtn = document.getElementById("accountRegisterBtn");
  const accountLoginBtn = document.getElementById("accountLoginBtn");
  const accountLogoutBtn = document.getElementById("accountLogoutBtn");
  const profileAvatar = document.getElementById("profileAvatar");
  const profileUsername = document.getElementById("profileUsername");
  const profilePid = document.getElementById("profilePid");
  const profileSubBadge = document.getElementById("profileSubBadge");
  const profileSince = document.getElementById("profileSince");
  const accSubDetail = document.getElementById("accSubDetail");
  const accHwidDetail = document.getElementById("accHwidDetail");
  const redeemKeyForm = document.getElementById("redeemKeyForm");
  const redeemKeyInput = document.getElementById("redeemKeyInput");
  const redeemKeyMsg = document.getElementById("redeemKeyMsg");
  const userKeysLedger = document.getElementById("userKeysLedger");
  const wmPreviewUser = document.getElementById("wmPreviewUser");
  const changePasswordForm = document.getElementById("changePasswordForm");
  const oldPasswordInput = document.getElementById("oldPasswordInput");
  const newPasswordInput = document.getElementById("newPasswordInput");
  const pwdChangeMsg = document.getElementById("pwdChangeMsg");

  const previewModules = document.getElementById("previewModules");
  const previewCountText = document.getElementById("previewCountText");
  const downloadLoaderBtn = document.getElementById("downloadLoaderBtn");
  const downloadButtons = document.querySelectorAll("[data-download-loader]");
  const downloadFeedback = document.getElementById("downloadFeedback");

  let modalMode = "register";
  let pendingActionAfterAuth = null; // { type: "download" | "buy" | "trial", productId?: string }
  let customModalSubtitle = null;
  let feedbackTimer = null;

  let currentCurrency = "rub";
  let checkoutProductId = "31d";
  let checkoutPayMethod = "sbp";
  let checkoutPromoApplied = false;
  let lastIssuedKey = "";

  const deviceHwid = getDeviceHwid();

  // =========================================================================
  // Theme & Navigation
  // =========================================================================
  function applyTheme(theme) {
    const clean = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", clean);
    localStorage.setItem(THEME_KEY, clean);
  }

  applyTheme(localStorage.getItem(THEME_KEY) || "dark");
  themeToggle.addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    applyTheme(cur === "dark" ? "light" : "dark");
  });

  function switchTab(tabName) {
    const key = sections[tabName] ? tabName : "about";
    navButtons.forEach((btn) => btn.classList.toggle("active", btn.dataset.tab === key));
    Object.entries(sections).forEach(([k, el]) => el.classList.toggle("active", k === key));
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  navButtons.forEach((btn) => btn.addEventListener("click", () => switchTab(btn.dataset.tab)));
  document.querySelectorAll("[data-goto]").forEach((el) => {
    el.addEventListener("click", () => switchTab(el.dataset.goto));
  });
  document.querySelector(".brand-link").addEventListener("click", (e) => {
    e.preventDefault();
    switchTab("about");
  });

  if (previewModules) {
    previewModules.addEventListener("click", (e) => {
      const row = e.target.closest("[data-preview-mod]");
      if (!row) return;
      row.classList.toggle("on");
      const count = previewModules.querySelectorAll("[data-preview-mod].on").length;
      previewCountText.textContent = "Активно модулей: " + count;
    });
  }

  // =========================================================================
  // Pricing Currency Toggle & Promo Copy
  // =========================================================================
  function formatRub(val) {
    return `${Math.round(val)} ₽`;
  }

  function formatUsd(val) {
    return `$${val.toFixed(2)}`;
  }

  function renderPricingCurrency() {
    Object.values(PRODUCTS).forEach((p) => {
      const mainEl = document.querySelector(`[data-price-main="${p.id}"]`);
      const altEl = document.querySelector(`[data-price-alt="${p.id}"]`);
      if (!mainEl || !altEl) return;
      if (currentCurrency === "usd") {
        mainEl.textContent = formatUsd(p.usd);
        altEl.textContent = formatRub(p.rub);
      } else {
        mainEl.textContent = formatRub(p.rub);
        altEl.textContent = formatUsd(p.usd);
      }
    });
  }

  if (currencySwitch) {
    currencySwitch.addEventListener("click", (e) => {
      const btn = e.target.closest(".curr-btn");
      if (!btn) return;
      currentCurrency = btn.dataset.curr === "usd" ? "usd" : "rub";
      currencySwitch.querySelectorAll(".curr-btn").forEach((b) => {
        b.classList.toggle("active", b.dataset.curr === currentCurrency);
      });
      renderPricingCurrency();
    });
  }

  if (copyPromoBtn) {
    copyPromoBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(PROMO_CODE);
      } catch {}
      copyPromoLabel.textContent = "Скопировано!";
      setTimeout(() => {
        copyPromoLabel.textContent = "Копировать";
      }, 2000);
    });
  }

  // =========================================================================
  // Users, Accounts & Subscription Persistence
  // =========================================================================
  function loadUsers() {
    try {
      const list = JSON.parse(localStorage.getItem(USERS_KEY) || "[]");
      if (!Array.isArray(list)) return [];
      let migrated = false;
      let maxPid = list.reduce((acc, u) => (typeof u.pid === "number" && u.pid > acc ? u.pid : acc), 0);
      list.forEach((u) => {
        if (typeof u.pid !== "number" || u.pid < 1) {
          maxPid += 1;
          u.pid = maxPid;
          migrated = true;
        }
        if (!Array.isArray(u.purchasedKeys)) {
          u.purchasedKeys = [];
          migrated = true;
        }
      });
      if (migrated) saveUsers(list);
      return list;
    } catch {
      return [];
    }
  }

  function nextPid(users) {
    return users.reduce((acc, u) => (typeof u.pid === "number" && u.pid > acc ? u.pid : acc), 0) + 1;
  }

  function saveUsers(users) {
    localStorage.setItem(USERS_KEY, JSON.stringify(users));
  }

  function getSession() {
    try {
      return JSON.parse(localStorage.getItem(SESSION_KEY) || "null");
    } catch {
      return null;
    }
  }

  function getCurrentUserRecord() {
    const session = getSession();
    if (!session || !session.username) return null;
    const users = loadUsers();
    return users.find((u) => u.username.toLowerCase() === session.username.toLowerCase()) || null;
  }

  function updateCurrentUserRecord(mutator) {
    const session = getSession();
    if (!session || !session.username) return null;
    const users = loadUsers();
    const record = users.find((u) => u.username.toLowerCase() === session.username.toLowerCase());
    if (!record) return null;
    mutator(record);
    saveUsers(users);
    syncAccountUi();
    return record;
  }

  function setSession(userObj) {
    if (userObj) {
      localStorage.setItem(SESSION_KEY, JSON.stringify(userObj));
    } else {
      localStorage.removeItem(SESSION_KEY);
    }
    syncAccountUi();
  }

  async function hashPassword(password, salt) {
    if (window.crypto && window.crypto.subtle) {
      const data = new TextEncoder().encode(`${salt}:${password}:invoker`);
      const digest = await crypto.subtle.digest("SHA-256", data);
      return Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
    }
    return btoa(`${salt}:${password}`);
  }

  function formatRemainingTime(expiresAtMs) {
    const leftMs = expiresAtMs - Date.now();
    if (leftMs <= 0) return "";
    const totalMin = Math.floor(leftMs / 60000);
    const days = Math.floor(totalMin / 1440);
    const hours = Math.floor((totalMin % 1440) / 60);
    const mins = totalMin % 60;
    if (days >= 1) {
      return `${days} дн. ${hours} ч.`;
    }
    return `${hours} ч. ${String(mins).padStart(2, "0")} мин.`;
  }

  function getSubscriptionSummary(user) {
    if (!user || !user.subExpiresAt || user.subExpiresAt <= Date.now()) {
      return { active: false, isTrial: false, badge: "Нет подписки", detail: "Не активна — купите тариф или активируйте Trial 4ч" };
    }
    const rem = formatRemainingTime(user.subExpiresAt);
    const untilDate = new Date(user.subExpiresAt).toLocaleString("ru-RU", {
      day: "2-digit",
      month: "2-digit",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
    if (user.subPlan === "trial") {
      return {
        active: true,
        isTrial: true,
        badge: `Trial • ${rem}`,
        detail: `Trial 4ч активен (до ${untilDate})`,
      };
    }
    return {
      active: true,
      isTrial: false,
      badge: `Активна • ${rem}`,
      detail: `${user.subLabel || "Подписка"} до ${untilDate}`,
    };
  }

  function syncAccountUi() {
    const session = getSession();
    const users = loadUsers();
    const matched = session && session.username
      ? users.find((u) => u.username.toLowerCase() === session.username.toLowerCase())
      : null;
    const isLoggedIn = Boolean(matched);

    // Update HWID + Trial status on Pricing tab
    if (pricingHwidText) pricingHwidText.textContent = deviceHwid;
    const trialUsed = isTrialUsedForHwid(deviceHwid);
    if (pricingTrialState && claimTrialBtn && claimTrialBtnText) {
      if (matched && matched.subPlan === "trial" && matched.subExpiresAt > Date.now()) {
        pricingTrialState.textContent = `Активен • осталось ${formatRemainingTime(matched.subExpiresAt)}`;
        pricingTrialState.className = "trial-state-label ok";
        claimTrialBtn.disabled = true;
        claimTrialBtnText.textContent = "Trial уже активен";
      } else if (trialUsed) {
        pricingTrialState.textContent = "Уже использован на этом HWID (защита от абуза)";
        pricingTrialState.className = "trial-state-label used";
        claimTrialBtn.disabled = true;
        claimTrialBtnText.textContent = "Trial использован";
      } else {
        pricingTrialState.textContent = "Доступен 1 раз на этот HWID";
        pricingTrialState.className = "trial-state-label";
        claimTrialBtn.disabled = false;
        claimTrialBtnText.textContent = "Активировать Trial 4 часа";
      }
    }

    // Update registration counter hint
    if (regLimitNote) {
      const regCount = users.filter((u) => !u.regHwid || u.regHwid === deviceHwid).length;
      const left = Math.max(0, MAX_ACCOUNTS_PER_HWID - regCount);
      regLimitNote.textContent =
        left > 0
          ? `Защита от спама: можно создать ещё ${left} из ${MAX_ACCOUNTS_PER_HWID} аккаунтов на этот HWID`
          : `Лимит регистраций на этот HWID исчерпан (${MAX_ACCOUNTS_PER_HWID}/${MAX_ACCOUNTS_PER_HWID})`;
    }

    if (isLoggedIn) {
      const name = matched.username;
      const pid = matched.pid || 1;
      const initial = name.charAt(0).toUpperCase() || "I";
      const sub = getSubscriptionSummary(matched);

      headerAuthBtn.classList.add("hidden");
      headerUserBtn.classList.remove("hidden");
      headerUserAvatar.textContent = initial;
      headerUserName.textContent = name;

      accountGuest.classList.add("hidden");
      accountDashboard.classList.remove("hidden");
      profileAvatar.textContent = initial;
      profileUsername.textContent = name;
      if (profilePid) profilePid.textContent = `PID #${pid}`;
      if (profileSubBadge) {
        profileSubBadge.textContent = sub.badge;
        profileSubBadge.classList.toggle("inactive", !sub.active);
      }
      if (accSubDetail) accSubDetail.textContent = sub.detail;
      if (accHwidDetail) {
        accHwidDetail.textContent = matched.boundHwid ? `${matched.boundHwid} (привязан)` : "Не привязан (чистый)";
      }
      wmPreviewUser.textContent = name;
      profileSince.textContent = `Аккаунт активен (${matched.createdAt || "сегодня"}) • Minecraft 1.21.11`;

      renderUserKeysLedger(matched);
    } else {
      headerAuthBtn.classList.remove("hidden");
      headerUserBtn.classList.add("hidden");
      accountGuest.classList.remove("hidden");
      accountDashboard.classList.add("hidden");
    }

    if (downloadLoaderBtn) {
      downloadLoaderBtn.classList.toggle("is-locked", !isLoggedIn);
      downloadLoaderBtn.setAttribute(
        "title",
        isLoggedIn ? "Скачать InvokerLoader.exe" : "Требуется вход или регистрация"
      );
    }
    if (downloadFeedback) {
      clearTimeout(feedbackTimer);
      downloadFeedback.classList.remove("ok");
      downloadFeedback.classList.toggle("locked", !isLoggedIn);
      downloadFeedback.textContent = isLoggedIn
        ? "InvokerLoader.exe • Автономная сборка • Подписка / Trial 4ч"
        : "Для скачивания войдите или зарегистрируйтесь";
    }
  }

  function renderUserKeysLedger(user) {
    if (!userKeysLedger) return;
    const keys = Array.isArray(user.purchasedKeys) ? user.purchasedKeys : [];
    if (keys.length === 0) {
      userKeysLedger.innerHTML =
        '<div class="keys-empty">У вас пока нет купленных ключей — выберите тариф во вкладке «Тарифы».</div>';
      return;
    }

    userKeysLedger.innerHTML = "";
    keys
      .slice()
      .reverse()
      .forEach((entry) => {
        const redeemed = isKeyRedeemed(entry.key);
        const row = document.createElement("div");
        row.className = "key-ledger-row";
        row.innerHTML = `
          <div class="key-ledger-info">
            <code>${entry.key}</code>
            <span>${entry.productName} • ${entry.paidText || ""}</span>
          </div>
          <div class="key-ledger-actions">
            <span class="key-status-pill ${redeemed ? "used" : "ready"}">${redeemed ? "Активирован" : "Готов"}</span>
            <button type="button" class="btn-mini-copy" data-copy-key="${entry.key}">Копировать</button>
            ${redeemed ? "" : `<button type="button" class="btn-mini-activate" data-quick-redeem="${entry.key}">Активировать</button>`}
          </div>
        `;
        userKeysLedger.appendChild(row);
      });
  }

  if (userKeysLedger) {
    userKeysLedger.addEventListener("click", async (e) => {
      const copyBtn = e.target.closest("[data-copy-key]");
      if (copyBtn) {
        const k = copyBtn.dataset.copyKey;
        try {
          await navigator.clipboard.writeText(k);
        } catch {}
        copyBtn.textContent = "Скопировано";
        setTimeout(() => (copyBtn.textContent = "Копировать"), 1600);
        return;
      }
      const actBtn = e.target.closest("[data-quick-redeem]");
      if (actBtn) {
        const res = redeemKeyOnAccount(actBtn.dataset.quickRedeem);
        if (redeemKeyMsg) {
          redeemKeyMsg.classList.toggle("ok", res.ok);
          redeemKeyMsg.textContent = res.message;
        }
      }
    });
  }

  // =========================================================================
  // Key Activation & 4-Hour HWID Trial Logic
  // =========================================================================
  function redeemKeyOnAccount(rawKey) {
    const user = getCurrentUserRecord();
    if (!user) return { ok: false, message: "Войдите в аккаунт для активации ключа" };

    const check = verifyLicenseKey(rawKey);
    if (!check.valid) return { ok: false, message: check.error };
    if (isKeyRedeemed(check.key)) {
      return { ok: false, message: "Этот ключ уже был активирован ранее" };
    }

    const prod = check.product;
    markKeyRedeemed(check.key);

    if (prod.isHwidReset) {
      updateCurrentUserRecord((u) => {
        u.boundHwid = null;
      });
      return { ok: true, message: "HWID успешно сброшен! Можно привязать новый ПК." };
    }

    const addMs = prod.days * 24 * 60 * 60 * 1000;
    updateCurrentUserRecord((u) => {
      const now = Date.now();
      const base = u.subExpiresAt && u.subExpiresAt > now && u.subPlan !== "trial" ? u.subExpiresAt : now;
      u.subExpiresAt = base + addMs;
      u.subPlan = prod.id;
      u.subLabel = prod.name;
      if (!u.boundHwid) u.boundHwid = deviceHwid;
    });

    return { ok: true, message: `Ключ активирован: ${prod.name} (+${prod.days} дн.)!` };
  }

  function claimFourHourTrial() {
    const user = getCurrentUserRecord();
    if (!user) {
      pendingActionAfterAuth = { type: "trial" };
      openAuthModal("register", "Войдите или зарегистрируйтесь, чтобы активировать Trial 4ч");
      return;
    }

    if (isTrialUsedForHwid(deviceHwid)) {
      if (trialInlineMsg) {
        trialInlineMsg.classList.remove("ok");
        trialInlineMsg.textContent = `Trial уже был использован на HWID ${deviceHwid} — абуз заблокирован`;
      }
      syncAccountUi();
      return;
    }

    if (user.subExpiresAt && user.subExpiresAt > Date.now() && user.subPlan !== "trial") {
      if (trialInlineMsg) {
        trialInlineMsg.classList.remove("ok");
        trialInlineMsg.textContent = "У вас уже активна платная подписка";
      }
      return;
    }

    markTrialUsedForHwid(deviceHwid);
    updateCurrentUserRecord((u) => {
      u.subExpiresAt = Date.now() + TRIAL_DURATION_MS;
      u.subPlan = "trial";
      u.subLabel = "Trial 4 часа";
      u.boundHwid = deviceHwid;
    });

    if (trialInlineMsg) {
      trialInlineMsg.classList.add("ok");
      trialInlineMsg.textContent = "Trial на 4 часа активирован и привязан к вашему HWID!";
    }
  }

  if (claimTrialBtn) {
    claimTrialBtn.addEventListener("click", claimFourHourTrial);
  }

  if (redeemKeyForm) {
    redeemKeyForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const res = redeemKeyOnAccount(redeemKeyInput.value);
      redeemKeyMsg.classList.toggle("ok", res.ok);
      redeemKeyMsg.textContent = res.message;
      if (res.ok) redeemKeyInput.value = "";
    });
  }

  // =========================================================================
  // Test Checkout Modal (Requires Account + Promo NEW2027YEAR + СБП / Карта)
  // =========================================================================
  function getDiscountedPrices(prod, withPromo) {
    const mult = withPromo ? 1 - PROMO_DISCOUNT : 1;
    const rub = Math.round(prod.rub * mult);
    const usd = Number((prod.usd * mult).toFixed(2));
    return { rub, usd, savedRub: prod.rub - rub, savedUsd: Number((prod.usd - usd).toFixed(2)) };
  }

  function refreshCheckoutSummary() {
    const prod = PRODUCTS[checkoutProductId];
    if (!prod) return;
    const prices = getDiscountedPrices(prod, checkoutPromoApplied);
    summaryBasePrice.textContent = `${formatRub(prod.rub)} / ${formatUsd(prod.usd)}`;
    if (checkoutPromoApplied) {
      summaryDiscountRow.classList.remove("hidden");
      summaryDiscountVal.textContent = `−${formatRub(prices.savedRub)} / −${formatUsd(prices.savedUsd)}`;
    } else {
      summaryDiscountRow.classList.add("hidden");
    }
    summaryFinalPrice.innerHTML = `${formatRub(prices.rub)} <small>(${formatUsd(prices.usd)})</small>`;
    confirmPayBtnText.textContent =
      checkoutPayMethod === "sbp"
        ? `Оплатить по СБП — ${formatRub(prices.rub)} (тест)`
        : `Оплатить картой — ${formatRub(prices.rub)} (тест)`;
  }

  function openCheckoutModal(productId) {
    const user = getCurrentUserRecord();
    if (!user) {
      pendingActionAfterAuth = { type: "buy", productId };
      openAuthModal("register", "Для покупки тарифа необходимо войти или зарегистрироваться");
      return;
    }

    const prod = PRODUCTS[productId];
    if (!prod) return;
    checkoutProductId = productId;
    checkoutPayMethod = "sbp";
    checkoutPromoApplied = false;
    lastIssuedKey = "";

    checkoutTitle.textContent = prod.name;
    checkoutAccountName.textContent = `${user.username} (PID #${user.pid || 1})`;
    promoCodeInput.value = "";
    promoFeedbackMsg.textContent = "";
    promoFeedbackMsg.classList.remove("ok");
    confirmPayBtn.disabled = false;

    payMethods.querySelectorAll(".pay-method-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.method === "sbp");
    });
    payPanelSbp.classList.remove("hidden");
    payPanelCard.classList.add("hidden");

    checkoutFormStep.classList.remove("hidden");
    checkoutSuccessStep.classList.add("hidden");
    refreshCheckoutSummary();

    checkoutModal.classList.add("open");
    checkoutModal.setAttribute("aria-hidden", "false");
  }

  function closeCheckoutModal() {
    checkoutModal.classList.remove("open");
    checkoutModal.setAttribute("aria-hidden", "true");
  }

  document.querySelectorAll("[data-buy-product]").forEach((btn) => {
    btn.addEventListener("click", () => openCheckoutModal(btn.dataset.buyProduct));
  });

  if (checkoutCloseBtn) checkoutCloseBtn.addEventListener("click", closeCheckoutModal);
  if (checkoutModal) {
    checkoutModal.addEventListener("click", (e) => {
      if (e.target === checkoutModal) closeCheckoutModal();
    });
  }

  if (payMethods) {
    payMethods.addEventListener("click", (e) => {
      const btn = e.target.closest(".pay-method-btn");
      if (!btn) return;
      checkoutPayMethod = btn.dataset.method === "card" ? "card" : "sbp";
      payMethods.querySelectorAll(".pay-method-btn").forEach((b) => {
        b.classList.toggle("active", b.dataset.method === checkoutPayMethod);
      });
      payPanelSbp.classList.toggle("hidden", checkoutPayMethod !== "sbp");
      payPanelCard.classList.toggle("hidden", checkoutPayMethod !== "card");
      refreshCheckoutSummary();
    });
  }

  if (sbpBanks) {
    sbpBanks.addEventListener("click", (e) => {
      const chip = e.target.closest(".bank-chip");
      if (!chip) return;
      sbpBanks.querySelectorAll(".bank-chip").forEach((c) => c.classList.remove("active"));
      chip.classList.add("active");
    });
  }

  if (applyPromoBtn) {
    applyPromoBtn.addEventListener("click", () => {
      const entered = promoCodeInput.value.trim().toUpperCase();
      if (!entered) {
        checkoutPromoApplied = false;
        promoFeedbackMsg.classList.remove("ok");
        promoFeedbackMsg.textContent = "Введите промокод";
      } else if (entered === PROMO_CODE) {
        checkoutPromoApplied = true;
        promoFeedbackMsg.classList.add("ok");
        promoFeedbackMsg.textContent = "Зимний промокод NEW2027YEAR применён — скидка 10%!";
      } else {
        checkoutPromoApplied = false;
        promoFeedbackMsg.classList.remove("ok");
        promoFeedbackMsg.textContent = "Промокод не найден (попробуйте NEW2027YEAR)";
      }
      refreshCheckoutSummary();
    });
  }

  if (confirmPayBtn) {
    confirmPayBtn.addEventListener("click", () => {
      const prod = PRODUCTS[checkoutProductId];
      if (!prod || !getCurrentUserRecord()) return;

      confirmPayBtn.disabled = true;
      confirmPayBtnText.textContent = "Проверка тестового платежа...";

      setTimeout(() => {
        const key = generateLicenseKey(checkoutProductId);
        const prices = getDiscountedPrices(prod, checkoutPromoApplied);
        const methodLabel = checkoutPayMethod === "sbp" ? "СБП" : "Карта";
        const paidText = `${formatRub(prices.rub)} (${methodLabel}${checkoutPromoApplied ? ", -10%" : ""})`;

        updateCurrentUserRecord((u) => {
          if (!Array.isArray(u.purchasedKeys)) u.purchasedKeys = [];
          u.purchasedKeys.push({
            key,
            productId: prod.id,
            productName: prod.name,
            paidText,
            issuedAt: new Date().toLocaleString("ru-RU"),
          });
        });

        lastIssuedKey = key;
        issuedKeyProduct.textContent = `${prod.name} • ${paidText}`;
        issuedKeyValue.textContent = key;
        activateIssuedNowBtn.disabled = false;
        activateIssuedNowBtn.textContent = "Активировать сейчас";

        checkoutFormStep.classList.add("hidden");
        checkoutSuccessStep.classList.remove("hidden");
        confirmPayBtn.disabled = false;
      }, 550);
    });
  }

  if (copyIssuedKeyBtn) {
    copyIssuedKeyBtn.addEventListener("click", async () => {
      if (!lastIssuedKey) return;
      try {
        await navigator.clipboard.writeText(lastIssuedKey);
      } catch {}
      copyIssuedKeyBtn.textContent = "Скопировано!";
      setTimeout(() => (copyIssuedKeyBtn.textContent = "Копировать"), 1800);
    });
  }

  if (activateIssuedNowBtn) {
    activateIssuedNowBtn.addEventListener("click", () => {
      if (!lastIssuedKey) return;
      const res = redeemKeyOnAccount(lastIssuedKey);
      activateIssuedNowBtn.disabled = true;
      activateIssuedNowBtn.textContent = res.ok ? "Ключ активирован!" : res.message;
      if (res.ok && redeemKeyMsg) {
        redeemKeyMsg.classList.add("ok");
        redeemKeyMsg.textContent = res.message;
      }
    });
  }

  if (goToAccountAfterKeyBtn) {
    goToAccountAfterKeyBtn.addEventListener("click", () => {
      closeCheckoutModal();
      switchTab("account");
    });
  }

  // =========================================================================
  // Gated Launcher Download
  // =========================================================================
  const RELEASE_DOWNLOAD_URL =
    "https://github.com/invoker-client/invoker-client.github.io/releases/download/v1.1.0/InvokerLoader.exe";

  function getLoaderDownloadUrl() {
    const proto = window.location.protocol;
    const host = window.location.hostname;
    if (proto === "file:" || host === "127.0.0.1" || host === "localhost") {
      return "InvokerLoader.exe";
    }
    return RELEASE_DOWNLOAD_URL;
  }

  function triggerLoaderDownload(customMsg) {
    if (!getCurrentUserRecord()) return false;
    const link = document.createElement("a");
    link.href = getLoaderDownloadUrl();
    link.download = "InvokerLoader.exe";
    link.rel = "noopener";
    link.style.display = "none";
    document.body.appendChild(link);
    link.click();
    link.remove();

    if (downloadFeedback) {
      clearTimeout(feedbackTimer);
      downloadFeedback.classList.remove("locked");
      downloadFeedback.classList.add("ok");
      downloadFeedback.textContent = customMsg || "Загрузка InvokerLoader.exe началась...";
      feedbackTimer = setTimeout(() => {
        if (getCurrentUserRecord()) {
          downloadFeedback.classList.remove("ok");
          downloadFeedback.textContent = "InvokerLoader.exe • Автономная сборка • Подписка / Trial 4ч";
        }
      }, 4000);
    }
    return true;
  }

  downloadButtons.forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.preventDefault();
      if (!getCurrentUserRecord()) {
        pendingActionAfterAuth = { type: "download" };
        openAuthModal("register", "Войдите или зарегистрируйтесь, чтобы скачать лаунчер");
        return;
      }
      triggerLoaderDownload();
    });
  });

  // =========================================================================
  // Auth Modal (With HWID Account Registration Cap)
  // =========================================================================
  function setModalMode(mode) {
    modalMode = mode === "login" ? "login" : "register";
    modalTabs.dataset.mode = modalMode;
    modalTabs.querySelectorAll(".modal-tab-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.mode === modalMode);
    });
    modalSubtitle.textContent =
      customModalSubtitle ||
      (modalMode === "register"
        ? "Создайте новый аккаунт Invoker Client"
        : "Войдите в существующий аккаунт");
    modalSubmitBtn.textContent = modalMode === "register" ? "Создать аккаунт" : "Войти";
    if (regLimitNote) regLimitNote.classList.toggle("hidden", modalMode !== "register");
    modalMsg.textContent = "";
    modalMsg.classList.remove("ok");
  }

  function openAuthModal(mode, subtitleOverride) {
    customModalSubtitle = subtitleOverride || null;
    syncAccountUi();
    setModalMode(mode);
    authModal.classList.add("open");
    authModal.setAttribute("aria-hidden", "false");
    setTimeout(() => modalUsername.focus(), 60);
  }

  function closeAuthModal() {
    authModal.classList.remove("open");
    authModal.setAttribute("aria-hidden", "true");
    modalPassword.value = "";
    modalMsg.textContent = "";
    customModalSubtitle = null;
    pendingActionAfterAuth = null;
  }

  headerAuthBtn.addEventListener("click", () => openAuthModal("register"));
  headerUserBtn.addEventListener("click", () => switchTab("account"));
  accountRegisterBtn.addEventListener("click", () => openAuthModal("register"));
  accountLoginBtn.addEventListener("click", () => openAuthModal("login"));
  modalCloseBtn.addEventListener("click", closeAuthModal);

  authModal.addEventListener("click", (e) => {
    if (e.target === authModal) closeAuthModal();
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (authModal.classList.contains("open")) closeAuthModal();
      if (checkoutModal && checkoutModal.classList.contains("open")) closeCheckoutModal();
    }
  });

  modalTabs.addEventListener("click", (e) => {
    const btn = e.target.closest(".modal-tab-btn");
    if (btn) setModalMode(btn.dataset.mode);
  });

  function completePendingAction() {
    const action = pendingActionAfterAuth;
    pendingActionAfterAuth = null;
    if (!action) {
      switchTab("account");
      return;
    }
    if (action.type === "download") {
      switchTab("play");
      triggerLoaderDownload("Вход выполнен — загрузка InvokerLoader.exe началась...");
    } else if (action.type === "buy" && action.productId) {
      openCheckoutModal(action.productId);
    } else if (action.type === "trial") {
      switchTab("pricing");
      claimFourHourTrial();
    }
  }

  modalAuthForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const username = modalUsername.value.trim();
    const password = modalPassword.value;

    if (username.length < 3 || !/^[A-Za-z0-9_.-]+$/.test(username)) {
      modalMsg.textContent = "Никнейм: от 3 символов (латиница, цифры, _ . -)";
      return;
    }
    if (password.length < 4) {
      modalMsg.textContent = "Пароль должен быть не короче 4 символов";
      return;
    }

    const users = loadUsers();
    const existing = users.find((u) => u.username.toLowerCase() === username.toLowerCase());

    if (modalMode === "register") {
      if (existing) {
        modalMsg.textContent = "Этот никнейм уже занят — попробуйте войти";
        return;
      }
      // Enforce non-infinite registration cap per HWID!
      const hwidCount = users.filter((u) => !u.regHwid || u.regHwid === deviceHwid).length;
      if (hwidCount >= MAX_ACCOUNTS_PER_HWID) {
        modalMsg.textContent = `Лимит регистраций на этом HWID исчерпан (макс. ${MAX_ACCOUNTS_PER_HWID} аккаунта)`;
        return;
      }

      const salt = Math.random().toString(36).slice(2) + Date.now().toString(36);
      const hash = await hashPassword(password, salt);
      const createdAt = new Date().toLocaleDateString("ru-RU");
      const pid = nextPid(users);
      const record = {
        pid,
        username,
        salt,
        hash,
        createdAt,
        regHwid: deviceHwid,
        boundHwid: null,
        subExpiresAt: 0,
        subPlan: "",
        subLabel: "",
        purchasedKeys: [],
      };
      users.push(record);
      saveUsers(users);
      const nextAct = pendingActionAfterAuth;
      setSession({ pid, username, createdAt });
      closeAuthModal();
      pendingActionAfterAuth = nextAct;
      completePendingAction();
    } else {
      if (!existing) {
        modalMsg.textContent = "Аккаунт не найден — зарегистрируйтесь";
        return;
      }
      const hash = await hashPassword(password, existing.salt);
      if (hash !== existing.hash) {
        modalMsg.textContent = "Неверный пароль";
        return;
      }
      const nextAct = pendingActionAfterAuth;
      setSession({ pid: existing.pid, username: existing.username, createdAt: existing.createdAt });
      closeAuthModal();
      pendingActionAfterAuth = nextAct;
      completePendingAction();
    }
  });

  accountLogoutBtn.addEventListener("click", () => {
    setSession(null);
  });

  changePasswordForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const session = getSession();
    if (!session) return;
    const oldPwd = oldPasswordInput.value;
    const nextPwd = newPasswordInput.value;

    if (!oldPwd) {
      pwdChangeMsg.classList.remove("ok");
      pwdChangeMsg.textContent = "Введите старый пароль";
      return;
    }
    if (nextPwd.length < 4) {
      pwdChangeMsg.classList.remove("ok");
      pwdChangeMsg.textContent = "Новый пароль должен быть не короче 4 символов";
      return;
    }

    const users = loadUsers();
    const record = users.find((u) => u.username.toLowerCase() === session.username.toLowerCase());
    if (!record) {
      pwdChangeMsg.classList.remove("ok");
      pwdChangeMsg.textContent = "Аккаунт не найден";
      return;
    }

    const oldHash = await hashPassword(oldPwd, record.salt);
    if (oldHash !== record.hash) {
      pwdChangeMsg.classList.remove("ok");
      pwdChangeMsg.textContent = "Неверный старый пароль";
      return;
    }

    if (nextPwd === oldPwd) {
      pwdChangeMsg.classList.remove("ok");
      pwdChangeMsg.textContent = "Новый пароль должен отличаться от старого";
      return;
    }

    const nextSalt = Math.random().toString(36).slice(2) + Date.now().toString(36);
    record.salt = nextSalt;
    record.hash = await hashPassword(nextPwd, nextSalt);
    saveUsers(users);

    oldPasswordInput.value = "";
    newPasswordInput.value = "";
    pwdChangeMsg.classList.add("ok");
    pwdChangeMsg.textContent = "Пароль успешно обновлён";
    setTimeout(() => {
      pwdChangeMsg.textContent = "";
    }, 3500);
  });

  renderPricingCurrency();
  syncAccountUi();
})();
