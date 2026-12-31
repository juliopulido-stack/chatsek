// Firebase configuration
const firebaseConfig = {
    apiKey: "AIzaSyChRpWOi8UON6LvU3ERmSNQ04IwtRUoZDc",
    authDomain: "chatprivado-33d21.firebaseapp.com",
    projectId: "chatprivado-33d21",
    storageBucket: "chatprivado-33d21.firebasestorage.app",
    messagingSenderId: "823294283727",
    appId: "1:823294283727:web:f3df8f62461ed1d0004cba"
};

// Initialize Firebase using compat SDK
const app = firebase.initializeApp(firebaseConfig);

// App Check con reCAPTCHA v3 — REQUERIDO porque Firebase Console lo tiene activado
// tanto para Auth como para Firestore. Sin esto, el login y el envío de mensajes fallan.
try {
    if (typeof firebase !== 'undefined' && typeof firebase.appCheck === 'function') {
        const appCheck = firebase.appCheck();
        appCheck.activate(
            new firebase.appCheck.ReCaptchaV3Provider('6LdyqYMsAAAAAPjGQD-PSjuIjarpCBXO-E-sw9sW'),
            true
        );
        console.log("ChatSEK v3.4.28 - App Check activado.");
    }
} catch (e) {
    console.error("App Check error:", e.message);
}

const db = firebase.firestore();
const auth = firebase.auth();
// Storage ya no se usa (el plan gratuito Spark no lo permite): audios y fotos van en Firestore.
const storage = (typeof firebase.storage === 'function') ? firebase.storage() : null;

// ─── Security Helper: XSS Prevention ───────────────────────────────────────
// Escapes HTML special characters before inserting user content into the DOM.
function escapeHtml(str) {
    if (!str) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#x27;');
}

// ─── Privacy & SHA-256 Email Hash Helper ────────────────────────────────────
function sha256FallbackHex(bytes) {
    const K = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    ];
    const H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    const l = bytes.length;
    const bitLen = l * 8;
    const paddedLen = Math.ceil((l + 9) / 64) * 64;
    const buf = new Uint8Array(paddedLen);
    buf.set(bytes);
    buf[l] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
    dv.setUint32(paddedLen - 4, bitLen >>> 0, false);
    const w = new Uint32Array(64);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    for (let i = 0; i < paddedLen; i += 64) {
        for (let t = 0; t < 16; t++) w[t] = dv.getUint32(i + t * 4, false);
        for (let t = 16; t < 64; t++) {
            const s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >>> 3);
            const s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >>> 10);
            w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
        }
        let [a, b, c, d, e, f, g, h] = H;
        for (let t = 0; t < 64; t++) {
            const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const ch = (e & f) ^ (~e & g);
            const temp1 = (h + S1 + ch + K[t] + w[t]) >>> 0;
            const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const maj = (a & b) ^ (a & c) ^ (b & c);
            const temp2 = (S0 + maj) >>> 0;
            h = g; g = f; f = e; e = (d + temp1) >>> 0;
            d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
        }
        H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
        H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    return H.map(x => x.toString(16).padStart(8, '0')).join('');
}

async function sha256Hex(str) {
    const normalized = String(str || '').trim().toLowerCase();
    if (!normalized) return '';
    const bytes = new TextEncoder().encode(normalized);
    if (window.crypto && window.crypto.subtle && typeof window.crypto.subtle.digest === 'function') {
        const buf = await window.crypto.subtle.digest('SHA-256', bytes);
        return Array.from(new Uint8Array(buf)).map(x => x.toString(16).padStart(2, '0')).join('');
    }
    return sha256FallbackHex(bytes);
}

// Nunca exponer email ni contraseña en objetos de usuario en memoria
function sanitizeUserObject(uid, raw) {
    const clean = Object.assign({}, raw || {});
    delete clean.email;
    delete clean.password;
    clean.uid = uid;
    return clean;
}

// State
let currentUserData = null;
let activeChatUser = null;
let allMessages = [];
let allUsers = [];
let allGroups = [];
let myStream = null;
let currentCallId = null;
let isAudioOnlyCall = false;
let isCaller = false;
let webrtcInitTimeout = null;
let audioContext = null;

// New message mechanics
let editingMessageId = null;
let replyingToMessage = null;
let isUserBanned = false; // New global ban state
let isAccountBlocked = false;
let blockedSelfUnsub = null;
let unblockChatUnsub = null;
let unblockGroupId = null;
let unblockSendBusy = false;
const unblockUsersCache = {};
let unsubscribeMessages = null;
let unsubscribeUsers = null;
let unsubscribeGroups = null;
let editingUserId = null;
let jitsiApi = null;
let processedCallIds = new Set(); // To avoid duplicate alerts
let readMessageIds = new Set();   // IDs de mensajes ya leídos localmente
let listenerStartTime = Date.now(); // Used to filter out old messages upon login

// v3.4.9 - estado de las nuevas funciones
let typingSeenAt = {};              // uid -> momento local en que vimos actividad de escritura
let groupsListenerActive = false;   // evita re-suscribir grupos en cada cambio de presencia
let lastRenderedChatUid = null;     // para no mover el scroll si lees mensajes antiguos

// Voice Recording State (Removed duplicate variables)

// Inactivity Settings
let idleTimeout;
let logoutTimeout;
const IDLE_TIME_LIMIT = 5 * 60 * 1000; // 5 minutes
const LOGOUT_TIME_LIMIT = 2 * 60 * 1000; // 2 minutes

// DOM Elements
const loginScreen = document.getElementById('login-screen');
const chatScreen = document.getElementById('chat-screen');
const loginForm = document.getElementById('login-form');
const emailInput = document.getElementById('email');
const passwordInput = document.getElementById('password');
const errorMessage = document.getElementById('error-message');
const forgotPasswordBtn = document.getElementById('forgot-password');

const myProfileImg = document.getElementById('my-profile-img');
const currentUserName = document.getElementById('current-user-name');
const btnLogout = document.getElementById('btn-logout');
const btnAdminPanel = document.getElementById('btn-admin-panel');

const contactList = document.getElementById('contact-list');
const activeContactName = document.getElementById('active-contact-name');
const activeContactImg = document.getElementById('active-contact-img');
const chatHeaderInfo = document.querySelector('.chat-header-info');
const chatHeaderText = document.querySelector('.chat-header-text');
const chatStatus = document.querySelector('.status');
const chatMessages = document.getElementById('chat-messages');
const welcomeMessage = document.getElementById('welcome-message');
const chatInputArea = document.getElementById('chat-input-area');
const messageInput = document.getElementById('message-input');
const sendBtn = document.getElementById('send-btn');
const voiceBtn = document.getElementById('voice-btn');

// --- Audio Recording Logic ---
let mediaRecorder = null;
let audioChunks = [];
let recordingTimerInterval = null;
let recordingSeconds = 0;
let recordingCancelled = false;

const recordingBar = document.getElementById('recording-bar');
const recordingTimerEl = document.getElementById('recording-timer');
// cancelRecording y send-recording se obtienen lazy porque pueden ser null al cargar

function startRecording() {
    if (!activeChatUser) return;
    recordingCancelled = false;
    audioChunks = [];
    recordingSeconds = 0;

    navigator.mediaDevices.getUserMedia({ audio: true }).then(stream => {

        // Elegir el mejor formato disponible
        const mimeType = ['audio/webm;codecs=opus', 'audio/webm', 'audio/ogg;codecs=opus', 'audio/ogg']
            .find(t => MediaRecorder.isTypeSupported(t)) || '';

        try {
            mediaRecorder = new MediaRecorder(stream, mimeType ? { mimeType, audioBitsPerSecond: 32000 } : { audioBitsPerSecond: 32000 });
        } catch (e) {
            mediaRecorder = new MediaRecorder(stream);
        }

        // Recoger chunks continuamente
        mediaRecorder.ondataavailable = (e) => {
            if (e.data && e.data.size > 0) {
                audioChunks.push(e.data);
            }
        };

        mediaRecorder.onstop = () => {
            stream.getTracks().forEach(t => t.stop());
            stopRecordingUI();

            if (recordingCancelled) return;
            if (audioChunks.length === 0) {
                alert("No se grabó nada. Inténtalo de nuevo.");
                return;
            }

            const mimeUsed = mediaRecorder.mimeType || mimeType || 'audio/webm';
            const blob = new Blob(audioChunks, { type: mimeUsed });

            if (blob.size > 500 * 1024) {
                alert("⚠️ Audio demasiado largo. Máximo 30 segundos.");
                return;
            }

            // Se guarda en Firestore (colección "audios") y el mensaje solo lleva su id
            sendAudioNote(blob);
        };

        mediaRecorder.start(250); // chunk cada 250ms — más fiable
        startRecordingUI();

    }).catch((err) => {
        console.error("Micrófono error:", err);
        alert("No se pudo acceder al micrófono. Comprueba los permisos.");
    });
}

function stopRecording(cancel = false) {
    if (!mediaRecorder) return;
    if (mediaRecorder.state === 'inactive') return;
    recordingCancelled = cancel;
    mediaRecorder.stop(); // onstop se dispara cuando termina — no tocar nada más
}

function startRecordingUI() {
    recordingBar.style.display = 'flex';
    chatInputArea.style.display = 'none';
    voiceBtn.classList.add('recording');
    recordingSeconds = 0;
    recordingTimerEl.textContent = '0:00';
    recordingTimerInterval = setInterval(() => {
        recordingSeconds++;
        const m = Math.floor(recordingSeconds / 60);
        const s = recordingSeconds % 60;
        recordingTimerEl.textContent = `${m}:${s.toString().padStart(2, '0')}`;
        // Límite de 30 segundos
        if (recordingSeconds >= 30) stopRecording(false);
    }, 1000);
}

// Declared before stopRecordingUI to avoid temporal dead zone with let
let isRecording = false;

function stopRecordingUI() {
    clearInterval(recordingTimerInterval);
    recordingBar.style.display = 'none';
    chatInputArea.style.display = 'flex';
    voiceBtn.classList.remove('recording');
    isRecording = false;
}

// Clic en micro: empezar o parar grabación (sin enviar)
voiceBtn.addEventListener('click', (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (!isRecording) {
        isRecording = true;
        startRecording();
    } else {
        isRecording = false;
        stopRecording(true); // parar SIN enviar — el botón enviar es el que envía
    }
});

// Botones de grabación — usar listeners permanentes montados sobre el document si no coge bien a la primera
document.addEventListener('click', (e) => {
    const btnSend = e.target.closest('#send-recording');
    const btnCancel = e.target.closest('#cancel-recording');
    
    if (btnSend) {
        e.preventDefault();
        e.stopPropagation();
        isRecording = false;
        stopRecording(false);
    }
    
    if (btnCancel) {
        e.preventDefault();
        e.stopPropagation();
        isRecording = false;
        stopRecording(true);
    }
});


// Admin Modal Elements
const adminModal = document.getElementById('admin-modal');
const closeAdminModal = document.getElementById('close-admin-modal');
const adminUserList = document.getElementById('admin-user-list');
const adminCreateForm = document.getElementById('admin-create-user-form');
const adminFormTitle = document.getElementById('admin-form-title');
const adminFormSubmit = document.getElementById('admin-form-submit');
const adminFormCancel = document.getElementById('admin-form-cancel');
const optRoleAdmin = document.getElementById('opt-role-admin');
const optRoleSuperAdmin = document.getElementById('opt-role-superadmin');
const passwordContainer = document.getElementById('password-container');
const newUserPassword = document.getElementById('new-user-password');

// Call Modal Elements
const callModal = document.getElementById('call-modal');
const btnVideoCall = document.getElementById('btn-video-call');
const btnVoiceCall = document.getElementById('btn-voice-call');
const btnEndCall = document.getElementById('btn-end-call');
const jitsiContainer = document.getElementById('jitsi-container');

// Incoming Call Elements
const incomingCallOverlay = document.getElementById('incoming-call-overlay');
const callerAvatar = document.getElementById('caller-avatar');
const callerName = document.getElementById('caller-name');
const callTypeText = document.getElementById('call-type-text');
const btnAcceptCall = document.getElementById('btn-accept-call');
const btnDeclineCall = document.getElementById('btn-decline-call');

const idleModal = document.getElementById('idle-modal');
const btnIdleConfirm = document.getElementById('btn-idle-confirm');
const idleTimerDisplay = document.getElementById('idle-timer-display');

// Group Modal Elements
const btnNewGroup = document.getElementById('btn-new-group');
const groupModal = document.getElementById('group-modal');
const closeGroupModal = document.getElementById('close-group-modal');
const memberSelectionList = document.getElementById('member-selection-list');
const btnCreateGroupSubmit = document.getElementById('btn-create-group-submit');

// Dial Pad Elements
const dialpadModal = document.getElementById('dialpad-modal');
const btnOpenDialpad = document.getElementById('btn-dialpad');
const closeDialpadModal = document.getElementById('close-dialpad-modal');
const dialpadNumberDisplay = document.getElementById('dialpad-number');
const btnDialpadDelete = document.getElementById('btn-dialpad-delete');
const btnDialpadCall = document.getElementById('btn-dialpad-call');
const dialpadError = document.getElementById('dialpad-error');
const dialBtns = document.querySelectorAll('.dial-btn');
let currentDialedNumber = "";

// Directory Elements
const directoryModal = document.getElementById('directory-modal');
const btnOpenDirectory = document.getElementById('btn-directory');
const closeDirectoryModal = document.getElementById('close-directory-modal');
const directorySearchInput = document.getElementById('directory-search');
const directoryList = document.getElementById('directory-list');

const groupNameInput = document.getElementById('group-name');
var memberSearchInput = document.getElementById('member-search');
const btnBackSidebar = document.getElementById('btn-back-sidebar');
const appContainer = document.querySelector('.app-container');

(function checkRequiredElements() {
    const required = {
        loginScreen: document.getElementById('login-screen'),
        chatScreen: document.getElementById('chat-screen'),
        loginForm: document.getElementById('login-form'),
        contactList: document.getElementById('contact-list'),
        directoryModal: document.getElementById('directory-modal'),
        groupNameInput: document.getElementById('group-name'),
        memberSearchInput: document.getElementById('member-search'),
        appContainer: document.querySelector('.app-container')
    };
    const missing = Object.entries(required).filter(([k, v]) => !v).map(([k]) => k);
    if (missing.length > 0) {
        console.error(
            '⚠️ ChatSEK: faltan elementos del DOM esperados por app.js: ' + missing.join(', ') +
            '. Verifica que index.html y app.js se hayan subido juntos a GitHub.'
        );
    }
})();

// --- Profanity & Strike System ---
const PROFANITY_LIST = ["mierda", "puta", "puto", "gilipollas", "cabron", "cabrón", "follar", "hijo de puta", "joder", "coño", "maricon", "maricón", "zorra", "bollera", "pendejo", "idiota", "estupido", "estúpido"];

const STRIKE_BANS = {
    1: 1 * 60 * 60 * 1000,           // 1 hora
    2: 5 * 60 * 60 * 1000,           // 5 horas
    3: 24 * 60 * 60 * 1000,          // 1 día
    4: 15 * 24 * 60 * 60 * 1000,     // 15 días
    5: 30 * 24 * 60 * 60 * 1000,     // 1 mes
    6: "permanent"                    // Permanente
};

function hasProfanity(text) {
    const lowerText = text.toLowerCase();
    return PROFANITY_LIST.some(word => lowerText.includes(word));
}

async function applyStrike() {
    if (!auth.currentUser) return;

    const userRef = db.collection("users").doc(auth.currentUser.uid);
    const doc = await userRef.get();
    const data = doc.data();

    const currentStrikes = (data.strikes || 0) + 1;
    let banDuration = STRIKE_BANS[currentStrikes] || STRIKE_BANS[5];
    let banUntil = null;

    if (banDuration === "permanent" || currentStrikes >= 6) {
        banUntil = "permanent";
    } else {
        banUntil = firebase.firestore.Timestamp.fromMillis(Date.now() + banDuration);
    }

    await userRef.update({
        strikes: currentStrikes,
        banUntil: banUntil,
        status: "offline"
    });

    alert(`⚠️ SANCIÓN POR LENGUAJE INAPROPIADO\n\nHas acumulado ${currentStrikes} falta(s).\nTu cuenta ha sido suspendida temporalmente.`);
    location.reload(); // Force check
}

function getBlockInfo(data) {
    if (!data) return null;

    if (data.disabled === true) {
        return {
            type: 'disabled',
            title: 'Estás bloqueado',
            message: 'Tu cuenta ha sido desactivada por un administrador. Contacta con los SuperAdmins para llegar a un acuerdo y solicitar el desbloqueo.'
        };
    }

    if (!data.banUntil) return null;

    if (data.banUntil === "permanent") {
        return {
            type: 'ban',
            title: 'Estás bloqueado',
            message: 'Has sido suspendido permanentemente por acumular 6 faltas. Contacta con los SuperAdmins para llegar a un acuerdo y solicitar el desbloqueo.'
        };
    }

    const banDate = typeof data.banUntil.toMillis === 'function' ? data.banUntil.toMillis() : 0;
    const now = Date.now();
    if (now < banDate) {
        const timeLeft = banDate - now;
        const hours = Math.floor(timeLeft / (1000 * 60 * 60));
        const minutes = Math.max(1, Math.floor((timeLeft % (1000 * 60 * 60)) / (1000 * 60)));
        const days = Math.floor(hours / 24);

        let msg = `Tu cuenta está suspendida temporalmente. Quedan `;
        if (days > 0) msg += `${days} días y ${hours % 24} horas.`;
        else if (hours > 0) msg += `${hours} horas y ${minutes} minutos.`;
        else msg += `${minutes} minutos.`;
        msg += ` Contacta con los SuperAdmins si quieres hablar sobre el desbloqueo.`;

        return {
            type: 'ban',
            title: 'Estás bloqueado',
            message: msg
        };
    }

    return null;
}

function checkBanStatus(data) {
    const info = getBlockInfo(data);
    if (!info) return false;
    showAccountBlocked(info, true);
    return true;
}

function showAccountBlocked(info, watchSelf = false) {
    isUserBanned = true;
    isAccountBlocked = true;
    stopTyping();
    hideTimeWarning();
    hideParentalLock();

    let el = document.getElementById('account-blocked-overlay');
    if (!el) {
        el = document.createElement('div');
        el.id = 'account-blocked-overlay';
        el.innerHTML =
            '<div class="blocked-card">' +
                '<div class="bl-icon">🔒</div>' +
                '<h2 class="bl-title"></h2>' +
                '<p class="bl-text"></p>' +
                '<button type="button" class="btn-login" id="btn-contact-superadmins">💬 Contactar con SuperAdmins</button>' +
                '<button type="button" class="btn-secondary" id="btn-blocked-logout">Cerrar sesión</button>' +
            '</div>';
        document.body.appendChild(el);
        el.querySelector('#btn-contact-superadmins').addEventListener('click', openUnblockChat);
        el.querySelector('#btn-blocked-logout').addEventListener('click', async () => {
            try { await updateUserStatus('offline'); } catch (e) { /* no crítico */ }
            hideAccountBlocked();
            auth.signOut();
        });
    }
    el.querySelector('.bl-title').textContent = (info && info.title) || 'Estás bloqueado';
    el.querySelector('.bl-text').textContent = (info && info.message) || 'Tu cuenta está bloqueada.';
    el.style.display = 'flex';

    if (watchSelf && auth.currentUser && !blockedSelfUnsub) {
        const uid = auth.currentUser.uid;
        blockedSelfUnsub = db.collection('users').doc(uid).onSnapshot((snap) => {
            if (!snap.exists || !auth.currentUser) return;
            const nextData = { uid: snap.id, ...snap.data() };
            currentUserData = nextData;
            const nextBlock = getBlockInfo(nextData);
            if (!nextBlock) {
                hideAccountBlocked();
                handleUserLogin(auth.currentUser);
            } else {
                const ov = document.getElementById('account-blocked-overlay');
                if (ov) {
                    ov.querySelector('.bl-title').textContent = nextBlock.title;
                    ov.querySelector('.bl-text').textContent = nextBlock.message;
                }
            }
        }, (err) => console.warn('Listener de desbloqueo:', err.message));
    }
}

function hideAccountBlocked() {
    isUserBanned = false;
    isAccountBlocked = false;
    if (blockedSelfUnsub) { try { blockedSelfUnsub(); } catch (e) { } blockedSelfUnsub = null; }
    closeUnblockChat();
    const el = document.getElementById('account-blocked-overlay');
    if (el) el.style.display = 'none';
}

function ensureUnblockPopup() {
    let ov = document.getElementById('unblock-chat-popup');
    if (!ov) {
        ov = document.createElement('div');
        ov.id = 'unblock-chat-popup';
        ov.innerHTML =
            '<div class="unblock-chat-window">' +
                '<div class="unblock-chat-header">' +
                    '<h3 id="unblock-chat-title">Solicitud de desbloqueo</h3>' +
                    '<button type="button" class="unblock-chat-close" id="unblock-chat-close" title="Cerrar">✕</button>' +
                '</div>' +
                '<div class="unblock-chat-messages" id="unblock-chat-messages"></div>' +
                '<div class="unblock-chat-error" id="unblock-chat-error"></div>' +
                '<div class="unblock-chat-input-row">' +
                    '<input type="text" id="unblock-chat-input" placeholder="Escribe un mensaje..." maxlength="1000" autocomplete="off">' +
                    '<button type="button" id="unblock-chat-send">Enviar</button>' +
                '</div>' +
            '</div>';
        document.body.appendChild(ov);
        ov.querySelector('#unblock-chat-close').addEventListener('click', closeUnblockChat);
        ov.addEventListener('click', (e) => { if (e.target === ov) closeUnblockChat(); });
        ov.querySelector('#unblock-chat-send').addEventListener('click', sendUnblockMessage);
        ov.querySelector('#unblock-chat-input').addEventListener('keydown', (e) => {
            if (e.key === 'Enter' && !e.isComposing) {
                e.preventDefault();
                sendUnblockMessage();
            }
        });
    }
    return ov;
}

function closeUnblockChat() {
    if (unblockChatUnsub) { try { unblockChatUnsub(); } catch (e) { } unblockChatUnsub = null; }
    unblockGroupId = null;
    const ov = document.getElementById('unblock-chat-popup');
    if (ov) ov.style.display = 'none';
}

function showUnblockChatError(text) {
    const errEl = document.getElementById('unblock-chat-error');
    if (!errEl) return;
    if (!text) { errEl.textContent = ''; errEl.style.display = 'none'; return; }
    errEl.textContent = text;
    errEl.style.display = 'block';
}

async function resolveUnblockSenderName(uid) {
    if (auth.currentUser && uid === auth.currentUser.uid) return getDisplayName(currentUserData) || 'Tú';
    if (unblockUsersCache[uid]) return unblockUsersCache[uid];
    const fromAll = allUsers.find(u => u.uid === uid);
    if (fromAll) {
        unblockUsersCache[uid] = getDisplayName(fromAll);
        return unblockUsersCache[uid];
    }
    try {
        const doc = await db.collection('users').doc(uid).get();
        if (doc.exists) {
            const name = getDisplayName({ uid: doc.id, ...doc.data() });
            unblockUsersCache[uid] = name;
            return name;
        }
    } catch (e) { /* sin nombre */ }
    return 'SuperAdmin';
}

function renderUnblockMessages(msgs) {
    const box = document.getElementById('unblock-chat-messages');
    if (!box) return;
    box.innerHTML = '';
    if (!msgs || msgs.length === 0) {
        box.appendChild(mkEl('div', 'unblock-empty', 'Escribe aquí tu mensaje para hablar con los SuperAdmins y llegar a un acuerdo sobre tu desbloqueo.'));
        return;
    }
    const myUid = auth.currentUser ? auth.currentUser.uid : '';
    msgs.forEach((m) => {
        if (m.isDeleted) return;
        const isMine = m.senderId === myUid;
        const item = mkEl('div', 'unblock-msg' + (isMine ? ' mine' : ''));
        if (!isMine) {
            const senderEl = mkEl('div', 'unblock-msg-sender', unblockUsersCache[m.senderId] || 'SuperAdmin');
            item.appendChild(senderEl);
            if (!unblockUsersCache[m.senderId]) {
                resolveUnblockSenderName(m.senderId).then((n) => { senderEl.textContent = n; });
            }
        }
        const txt = mkEl('div', '');
        txt.textContent = m.text || '';
        item.appendChild(txt);
        item.appendChild(mkEl('div', 'unblock-msg-time', m.time || ''));
        box.appendChild(item);
    });
    box.scrollTop = box.scrollHeight;
}

async function openUnblockChat() {
    if (!auth.currentUser || !currentUserData) return;
    const ov = ensureUnblockPopup();
    const msgBox = ov.querySelector('#unblock-chat-messages');
    const titleEl = ov.querySelector('#unblock-chat-title');
    const sendBtnEl = ov.querySelector('#unblock-chat-send');
    const inputEl = ov.querySelector('#unblock-chat-input');
    const uid = auth.currentUser.uid;
    const displayAlias = getDisplayName(currentUserData) || currentUserData.name || 'Usuario';
    const groupName = `${displayAlias} solicitud de desbloqueo`;
    const gid = 'unblock_' + uid;

    titleEl.textContent = groupName;
    showUnblockChatError('');
    msgBox.innerHTML = '<div class="unblock-empty">Abriendo chat con los SuperAdmins…</div>';
    sendBtnEl.disabled = true;
    ov.style.display = 'flex';

    try {
        // Cargar lista actual de SuperAdmins para que todos entren en el grupo
        const superSnap = await db.collection('users').where('role', '==', 'super_admin').get();
        const superIds = [];
        superSnap.forEach(d => {
            const data = sanitizeUserObject(d.id, d.data());
            superIds.push(d.id);
            unblockUsersCache[d.id] = getDisplayName(data);
        });
        unblockUsersCache[uid] = displayAlias;

        const memberIds = Array.from(new Set([uid, ...superIds.slice(0, 4)])); // las reglas permiten el bloqueado + hasta 4 SuperAdmins
        const groupRef = db.collection('groups').doc(gid);
        // Consultar por members en lugar de groupRef.get() para evitar permission-denied si el doc aún no existe
        const myGroupsSnap = await db.collection('groups').where('members', 'array-contains', uid).get();
        const existingDoc = myGroupsSnap.docs.find(d => d.id === gid);

        if (!existingDoc) {
            await groupRef.set({
                name: groupName,
                members: memberIds,
                createdBy: uid,
                isUnblockRequest: true,
                unblockUserId: uid,
                createdAt: firebase.firestore.FieldValue.serverTimestamp()
            });
        } else {
            // Solo se toca el grupo si hace falta (p. ej. hay un SuperAdmin nuevo). Si Firestore no lo permite, no pasa nada: el chat ya existe.
            const existing = existingDoc.data() || {};
            const mergedMembers = Array.from(new Set([...(existing.members || []), ...memberIds]));
            if (mergedMembers.length !== (existing.members || []).length || existing.name !== groupName) {
                try {
                    await groupRef.update({
                        name: groupName,
                        members: mergedMembers,
                        isUnblockRequest: true,
                        unblockUserId: uid
                    });
                } catch (eUpd) { console.warn('No se pudo actualizar el grupo de desbloqueo (se sigue con el existente):', eUpd.message); }
            }
        }

        unblockGroupId = gid;
        sendBtnEl.disabled = false;
        if (unblockChatUnsub) { try { unblockChatUnsub(); } catch (e) { } }
        unblockChatUnsub = db.collection('messages')
            .where('groupId', '==', gid)
            .onSnapshot((snap) => {
                const list = [];
                snap.forEach(d => list.push({ id: d.id, ...d.data() }));
                list.sort((a, b) => {
                    const ta = a.timestamp && typeof a.timestamp.toMillis === 'function' ? a.timestamp.toMillis() : 0;
                    const tb = b.timestamp && typeof b.timestamp.toMillis === 'function' ? b.timestamp.toMillis() : 0;
                    return ta - tb;
                });
                renderUnblockMessages(list);
            }, (err) => {
                console.error('Error escuchando chat de desbloqueo:', err);
                showUnblockChatError('No se pudieron cargar los mensajes: ' + (err.code === 'permission-denied' ? 'sin permisos en Firestore.' : err.message));
            });
        setTimeout(() => inputEl.focus(), 100);
    } catch (e) {
        console.error('Error abriendo solicitud de desbloqueo:', e);
        msgBox.innerHTML = '<div class="unblock-empty">No se pudo abrir el grupo de desbloqueo.</div>';
        if (e.code === 'permission-denied') {
            showUnblockChatError('Sin permisos en Firestore. Asegúrate de tener publicadas las reglas actualizadas para solicitudes de desbloqueo.');
        } else {
            showUnblockChatError('Error: ' + e.message);
        }
    }
}

async function sendUnblockMessage() {
    if (!auth.currentUser || !unblockGroupId || unblockSendBusy) return;
    const inputEl = document.getElementById('unblock-chat-input');
    const sendBtnEl = document.getElementById('unblock-chat-send');
    if (!inputEl || !sendBtnEl) return;
    const text = inputEl.value.trim();
    if (!text) return;

    unblockSendBusy = true;
    sendBtnEl.disabled = true;
    showUnblockChatError('');
    try {
        const now = new Date();
        const time = `${now.getHours().toString().padStart(2, '0')}:${now.getMinutes().toString().padStart(2, '0')}`;
        await db.collection('messages').add({
            senderId: auth.currentUser.uid,
            groupId: unblockGroupId,
            text: text.slice(0, 1000),
            type: 'text',
            audioOnly: false,
            time: time,
            timestamp: firebase.firestore.FieldValue.serverTimestamp(),
            readBy: [auth.currentUser.uid]
        });
        inputEl.value = '';
    } catch (e) {
        console.error('Error enviando mensaje de desbloqueo:', e);
        if (e.code === 'permission-denied') {
            showUnblockChatError('No tienes permiso en Firestore para enviar mensajes mientras estás sancionado. Publica las reglas actualizadas de firestore.rules.');
        } else {
            showUnblockChatError('No se pudo enviar: ' + e.message);
        }
    } finally {
        unblockSendBusy = false;
        sendBtnEl.disabled = false;
        inputEl.focus();
    }
}

function showBanScreen(title, message) {
    isUserBanned = true;
    document.body.innerHTML = `
        <div style="background: #0f172a; height: 100vh; display: flex; align-items: center; justify-content: center; color: white; font-family: 'Inter', sans-serif; text-align: center; padding: 20px;">
            <div style="max-width: 500px; background: #1e293b; padding: 40px; border-radius: 20px; border: 2px solid #f43f5e; box-shadow: 0 0 50px rgba(244, 63, 94, 0.2);">
                <i class="fas fa-gavel" style="font-size: 60px; color: #f43f5e; margin-bottom: 20px;"></i>
                <h1 style="font-size: 32px; margin-bottom: 20px;">${escapeHtml(title)}</h1>
                <p style="color: #94a3b8; font-size: 18px; line-height: 1.6; margin-bottom: 30px;">${escapeHtml(message)}</p>
                <button id="btn-deleted-logout" class="btn-login" style="width: 100%;">Cerrar sesión</button>
            </div>
        </div>
    `;
    const btn = document.getElementById('btn-deleted-logout');
    if (btn) btn.addEventListener('click', () => { auth.signOut().finally(() => location.reload()); });
}

// --- Auth States ---

// v3.4.13: al crear un usuario desde el panel, Firebase abre una sesión momentánea con la cuenta nueva.
// Eso NO es un inicio de sesión real: antes disparaba handleUserLogin() para la cuenta recién creada,
// que la marcaba "en línea" y le reescribía el nombre/rol. Mientras dure la creación se ignoran esos eventos.
let isCreatingUser = false;

auth.onAuthStateChanged(async (user) => {
    if (isCreatingUser) return;
    if (user) {
        await handleUserLogin(user);
    } else {
        showLoginScreen();
    }
});

// V6 FIX: reservedNumbers removed — personal data must not be hardcoded in public source.
// Phone numbers are now always generated randomly and stored in Firestore.
async function generateUniquePhoneNumber() {
    let exists = true;
    let number = "";
    while (exists) {
        number = Math.floor(1000 + Math.random() * 9000).toString();
        const snapshot = await db.collection("users").where("phoneNumber", "==", number).get();
        if (snapshot.empty) exists = false;
    }
    return number;
}

async function handleUserLogin(user) {
    // Si se vuelve a entrar (p. ej. tras crear un usuario) se cierran antes las suscripciones anteriores
    if (unsubscribeMessages) unsubscribeMessages();
    if (unsubscribeUsers) unsubscribeUsers();
    if (unsubscribeGroups) unsubscribeGroups();
    groupsListenerActive = false;

    const userDocRef = db.collection("users").doc(user.uid);
    const doc = await userDocRef.get();

    if (!doc.exists) {
        // v3.4.15: una cuenta borrada por el SuperAdmin NO debe recrearse sola al volver a entrar
        try {
            const gone = await db.collection("deletedUsers").doc(user.uid).get();
            if (gone.exists) {
                showBanScreen("Cuenta eliminada", "Esta cuenta ha sido eliminada por un administrador y ya no puede entrar.");
                return;
            }
        } catch (eGone) { console.warn("No se pudo comprobar deletedUsers:", eGone.message); }
        const name = (user.email ? user.email.split('@')[0] : '') || 'Usuario';
        const myEmailHash = user.email ? await sha256Hex(user.email) : '';
        currentUserData = {
            uid: user.uid,
            emailHash: myEmailHash,
            name: name,
            role: "usuario",
            status: "online",
            pinnedChats: [],
            phoneNumber: await generateUniquePhoneNumber(),
            lastSeen: firebase.firestore.FieldValue.serverTimestamp()
        };
        await userDocRef.set(currentUserData);
    } else {
        const rawData = doc.data() || {};
        const myEmailHash = user.email ? await sha256Hex(user.email) : '';
        const needsEmailCleanup = ('email' in rawData) || ('password' in rawData) || (myEmailHash && rawData.emailHash !== myEmailHash);
        currentUserData = sanitizeUserObject(user.uid, rawData);
        if (myEmailHash) currentUserData.emailHash = myEmailHash;

        // Borra email en texto plano de Firestore y guarda solo su huella SHA-256
        if (needsEmailCleanup && myEmailHash) {
            try {
                await userDocRef.update({
                    emailHash: myEmailHash,
                    email: firebase.firestore.FieldValue.delete(),
                    password: firebase.firestore.FieldValue.delete()
                });
            } catch (eMig) {
                console.warn("No se pudo limpiar email en Firestore:", eMig.message);
            }
        }

        // Assign phone number if missing (migration)
        if (!currentUserData.phoneNumber) {
            currentUserData.phoneNumber = await generateUniquePhoneNumber();
            await userDocRef.update({ phoneNumber: currentUserData.phoneNumber });
        }

        // Check Disabled / Ban Status (muestra overlay en la misma pestaña con chat de desbloqueo)
        const blockInfo = getBlockInfo(currentUserData);
        if (blockInfo) {
            showAccountBlocked(blockInfo, true);
            return;
        }
        hideAccountBlocked();
        await updateUserStatus("online");
    }

    setupUsersListener();
    setupMessagesListener();
    showChatScreen();
    touchStreak();
    startIdleMonitoring();
    requestNotificationPermission();
    presenceHeartbeat(); // el latido periódico (más abajo) mantiene el "en línea" mientras se ve el chat
    startParentalWatch(); // v3.4.16: control parental (tiempo y horario) si el SuperAdmin lo ha activado
    startTimeRequestsWatch(); // v3.4.18: el SuperAdmin ve aquí las solicitudes de más tiempo
    checkMyBirthday(); // v3.4.20: sorpresa si hoy es tu cumpleaños
}

// --- Inactivity Logic ---

function startIdleMonitoring() {
    stopIdleMonitoring(); // Reset if already running
    resetIdleTimer();

    const events = ['mousemove', 'keydown', 'click', 'scroll', 'touchstart'];
    events.forEach(evt => {
        window.addEventListener(evt, resetIdleTimer);
    });
}

function stopIdleMonitoring() {
    clearTimeout(idleTimeout);
    clearTimeout(logoutTimeout);
    const events = ['mousemove', 'keydown', 'click', 'scroll', 'touchstart'];
    events.forEach(evt => {
        window.removeEventListener(evt, resetIdleTimer);
    });
}

function resetIdleTimer() {
    if (idleModal.classList.contains('active')) return; // Don't reset if modal is showing

    clearTimeout(idleTimeout);
    idleTimeout = setTimeout(showIdleModal, IDLE_TIME_LIMIT);
}

function showIdleModal() {
    idleModal.classList.add('active');
    updateUserStatus("offline"); // Mark as away/offline in background

    let secondsLeft = 120;
    idleTimerDisplay.textContent = `2:00`;

    clearInterval(window.logoutCountdown);
    window.logoutCountdown = setInterval(() => {
        secondsLeft--;
        const mins = Math.floor(secondsLeft / 60);
        const secs = secondsLeft % 60;
        idleTimerDisplay.textContent = `${mins}:${secs.toString().padStart(2, '0')}`;

        if (secondsLeft <= 0) {
            clearInterval(window.logoutCountdown);
            handleAutoLogout();
        }
    }, 1000);
}

async function handleAutoLogout() {
    idleModal.classList.remove('active');
    await updateUserStatus("offline");
    auth.signOut();
    alert("Sesión cerrada por inactividad.");
}

btnIdleConfirm.addEventListener('click', () => {
    idleModal.classList.remove('active');
    clearInterval(window.logoutCountdown);
    updateUserStatus("online");
    resetIdleTimer();
});

// --- Presence System ---
// v3.4.13: "en línea" = tiene el chat abierto y a la vista AHORA. Quien cierra la pestaña o el navegador
// no siempre llega a avisar, así que además de status === 'online' se exige un "latido" reciente.
const PRESENCE_HEARTBEAT_MS = 60 * 1000;   // cada minuto mientras se ve el chat
const ONLINE_STALE_MS = 3 * 60 * 1000;     // sin latido en 3 min => se considera desconectado

function isUserOnline(u) {
    if (!u || u.status !== 'online' || !u.lastSeen) return false;
    const ms = typeof u.lastSeen.toMillis === 'function' ? u.lastSeen.toMillis()
        : (typeof u.lastSeen.toDate === 'function' ? u.lastSeen.toDate().getTime() : new Date(u.lastSeen).getTime());
    if (!isFinite(ms)) return false;
    return (Date.now() - ms) < ONLINE_STALE_MS;
}

function presenceHeartbeat() {
    if (!auth.currentUser || isUserBanned || isAccountBlocked) return;
    if (!chatScreen.classList.contains('active')) return;          // en la pantalla de login no se está "en línea"
    if (document.visibilityState !== 'visible') return;           // pestaña oculta
    if (idleModal.classList.contains('active')) return;           // aviso de inactividad en pantalla
    updateUserStatus("online");
    trackUsage();                                                 // v3.4.16: suma el tiempo de uso del día
}
setInterval(presenceHeartbeat, PRESENCE_HEARTBEAT_MS);

// El "hace X" / "en línea" se recalcula solo, aunque nadie escriba nada
setInterval(() => {
    if (!auth.currentUser || !chatScreen.classList.contains('active')) return;
    updateHeaderStatus();
    const f = document.getElementById('contact-search-input');
    renderContacts(f ? f.value.toLowerCase() : '');
}, 30 * 1000);

async function updateUserStatus(status) {
    if (!auth.currentUser) return;
    try {
        const payload = {
            status: status,
            lastSeen: firebase.firestore.FieldValue.serverTimestamp()
        };
        if (status === 'offline') { payload.typingTo = null; payload.typingAt = null; }
        await db.collection("users").doc(auth.currentUser.uid).update(payload);
    } catch (e) {
        console.error("Error updating status:", e);
    }
}

// Handle Page Visibility (Online/Away)
document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') {
        presenceHeartbeat();
    } else {
        // We set to offline or away when tab is hidden to be more accurate
        updateUserStatus("offline");
    }
});

// Handle Window Close (pagehide también cubre el móvil al cerrar o cambiar de app)
window.addEventListener('pagehide', () => {
    if (auth.currentUser) {
        db.collection("users").doc(auth.currentUser.uid).update({ status: "offline" }).catch(() => { });
    }
});
window.addEventListener('beforeunload', (event) => {
    if (auth.currentUser) {
        // Use a synchronous-ish update or navigator.sendBeacon if needed,
        // but for Firestore, a direct update usually works if not too many fields.
        db.collection("users").doc(auth.currentUser.uid).update({
            status: "offline",
            lastSeen: firebase.firestore.FieldValue.serverTimestamp()
        });
    }
});

function showLoginScreen() {
    currentUserData = null;
    activeChatUser = null;
    allUsers = [];
    allGroups = [];
    if (unsubscribeMessages) unsubscribeMessages();
    if (unsubscribeUsers) unsubscribeUsers();
    if (unsubscribeGroups) unsubscribeGroups();
    groupsListenerActive = false;
    stopParentalWatch();
    stopTimeRequestsWatch();
    hideAccountBlocked();
    lastUsageTick = 0;
    lastActivatedChatUid = null;
    draftsCache = null;
    { const bo = document.getElementById('birthday-overlay'); if (bo) bo.style.display = 'none'; }
    setPasswordVisible(false); // la contraseña vuelve a ocultarse al cerrar sesión
    chatScreen.classList.remove('active');
    loginScreen.classList.add('active');
}

// --- Alias / Display Name Helper ---
function getDisplayName(user) {
    return (user && user.alias && user.alias.trim()) ? user.alias.trim() : user.name;
}

// Foto de perfil personalizada (feature 4): si el usuario subió foto se usa esa,
// si no, avatar generado con sus iniciales. Solo se aceptan URLs https.
const AVATAR_DATA_RE = /^data:image\/jpeg;base64,[A-Za-z0-9+\/=]+$/;
function isSafeAvatarUrl(u) {
    return typeof u === 'string' &&
        (u.startsWith('https://') || (u.length < 60000 && AVATAR_DATA_RE.test(u)));
}

function getAvatarUrl(user, bg = 'random', size = 100) {
    if (user && isSafeAvatarUrl(user.photoURL)) {
        return user.photoURL;
    }
    const name = user ? getDisplayName(user) : 'User';
    return `https://ui-avatars.com/api/?name=${encodeURIComponent(name)}&background=${bg}&color=fff&size=${size}`;
}

function showChatScreen() {
    const displayName = getDisplayName(currentUserData);
    myProfileImg.src = getAvatarUrl(currentUserData, '00a884', 100);
    const roleClass = `role-${currentUserData.role}`;
    currentUserName.innerHTML = `${escapeHtml(displayName)} <span class="role-badge ${roleClass}">${escapeHtml(currentUserData.role)}</span>`;

    btnAdminPanel.style.display = (currentUserData.role === 'admin' || currentUserData.role === 'super_admin') ? 'block' : 'none';

    loginScreen.classList.remove('active');
    chatScreen.classList.add('active');
}

// --- SEK-Time Call Logic ---

btnVideoCall.addEventListener('click', () => startCall(false));
btnVoiceCall.addEventListener('click', () => startCall(true));

function startCall(audioOnly, isReceiver = false, remoteUser = null) {
    const targetUser = isReceiver ? remoteUser : activeChatUser;
    if (!targetUser || targetUser.isSelfNotes) return;

    // Verify Jitsi library availability
    if (typeof JitsiMeetExternalAPI === 'undefined') {
        alert("⚠️ Error: La librería de SEK-Time no se ha cargado correctamente. Por favor, recarga la página.");
        console.error("JitsiMeetExternalAPI is not defined");
        return;
    }

    callModal.classList.add('active');
    incomingCallOverlay.classList.remove('active');
    jitsiContainer.innerHTML = ''; // Clear previous calls

    // Show loader
    const loader = document.getElementById('jitsi-loader');
    if (loader) loader.classList.remove('jitsi-hidden');

    // Multi-stage safety nets for the loader
    const loaderTimeoutFast = setTimeout(() => {
        if (loader && !loader.classList.contains('jitsi-hidden')) {
            console.warn("Jitsi: Connection taking longer than expected...");
        }
    }, 5000);

    const loaderTimeoutFinal = setTimeout(() => {
        if (loader) loader.classList.add('jitsi-hidden');
        console.error("Jitsi: Connection timeout, hiding loader");
    }, 15000);

    try {
        const domain = "meet.jit.si";
        const ids = [auth.currentUser.uid, targetUser.uid].sort();
        const roomName = `ChatSEK-${ids[0].substring(0, 8)}-${ids[1].substring(0, 8)}`;

        const options = {
            roomName: roomName,
            width: '100%',
            height: '100%',
            parentNode: jitsiContainer,
            userInfo: {
                displayName: currentUserData.name
            },
            configOverwrite: {
                prejoinPageEnabled: false,
                prejoinConfig: { enabled: false },
                startWithAudioMuted: false,
                startWithVideoMuted: audioOnly,
                disableDeepLinking: true,
                enableWelcomePage: false,
                enableClosePage: false
            },
            interfaceConfigOverwrite: {
                SHOW_JITSI_WATERMARK: false,
                DEFAULT_REMOTE_DISPLAY_NAME: 'Usuario SEK',
                TOOLBAR_BUTTONS: [
                    'microphone', 'camera', 'desktop', 'fullscreen',
                    'fodeviceselection', 'hangup', 'profile', 'chat', 'settings', 'tileview'
                ]
            }
        };

        jitsiApi = new JitsiMeetExternalAPI(domain, options);

        jitsiApi.addEventListeners({
            readyToClose: endCall,
            videoConferenceLeft: endCall,
            videoConferenceJoined: () => {
                console.log("SEK-Time: Conexión establecida correctamente");
                clearTimeout(loaderTimeoutFast);
                clearTimeout(loaderTimeoutFinal);
                if (loader) loader.classList.add('jitsi-hidden');
            },
            participantJoined: (event) => {
                console.log("SEK-Time: Participante unido:", event.displayName);
            },
            cameraError: (error) => {
                console.error("SEK-Time: Error de cámara:", error);
                alert("No se pudo acceder a la cámara. Revisa los permisos de tu navegador.");
                if (loader) loader.classList.add('jitsi-hidden');
            },
            micError: (error) => {
                console.error("SEK-Time: Error de micrófono:", error);
            }
        });

        if (!isReceiver) {
            const type = audioOnly ? "Llamada de voz" : "Videollamada";
            sendMessage(`📞 ${type} iniciada. Únete ahora.`, 'call', audioOnly);
        }
    } catch (error) {
        console.error("SEK-Time: Error crítico iniciando llamada:", error);
        alert("Hubo un error al iniciar la llamada. Por favor, inténtalo de nuevo.");
        clearTimeout(loaderTimeoutFast);
        clearTimeout(loaderTimeoutFinal);
        if (loader) loader.classList.add('jitsi-hidden');
        endCall();
    }
}

function endCall() {
    if (jitsiApi) {
        jitsiApi.dispose();
        jitsiApi = null;
    }
    jitsiContainer.innerHTML = '';
    callModal.classList.remove('active');
}

btnEndCall.addEventListener('click', endCall);

// --- Incoming Call UI ---

function handleIncomingCall(msg) {
    if (processedCallIds.has(msg.id)) return;
    processedCallIds.add(msg.id);

    const caller = allUsers.find(u => u.uid === msg.senderId);
    if (!caller) return;

    const callerDisplayName = getDisplayName(caller);
    callerName.textContent = callerDisplayName;
    callerAvatar.src = getAvatarUrl(caller, 'random', 200);
    callTypeText.textContent = msg.audioOnly ? "Llamada de voz entrante..." : "Videollamada entrante...";

    incomingCallOverlay.classList.add('active');

    // Button handlers for this specific call
    btnAcceptCall.onclick = () => {
        startCall(msg.audioOnly || false, true, caller);
    };

    btnDeclineCall.onclick = () => {
        incomingCallOverlay.classList.remove('active');
    };

    // Auto-close after 30 seconds if not answered
    setTimeout(() => {
        incomingCallOverlay.classList.remove('active');
    }, 30000);
}

// --- Admin Panel Logic ---

btnAdminPanel.addEventListener('click', () => {
    adminModal.classList.add('active');
    resetAdminForm();
    renderAdminUserList();
    prepareAdminTabs();
});

closeAdminModal.addEventListener('click', () => adminModal.classList.remove('active'));

function resetAdminForm() {
    editingUserId = null;
    adminFormTitle.textContent = "Crear Nuevo Usuario";
    adminFormSubmit.textContent = "Registrar Usuario";
    adminFormCancel.style.display = "none";
    const emailField = document.getElementById('new-user-email');
    emailField.style.display = '';
    emailField.disabled = false;
    emailField.required = true;
    const aliasField = document.getElementById('new-user-alias');
    if (aliasField) aliasField.value = '';
    const resetBox = document.getElementById('edit-password-reset-box');
    if (resetBox) resetBox.style.display = 'none';
    const resetBtn = document.getElementById('btn-admin-send-reset');
    if (resetBtn) resetBtn.style.display = 'none';
    passwordContainer.style.display = "block";
    newUserPassword.required = true;
    newUserPassword.type = "password";
    newUserPassword.placeholder = "Contraseña";
    adminCreateForm.reset();

    if (currentUserData.role === 'super_admin') {
        optRoleAdmin.style.display = 'block';
        optRoleSuperAdmin.style.display = 'block';
    } else {
        optRoleAdmin.style.display = 'none';
        optRoleSuperAdmin.style.display = 'none';
        document.getElementById('new-user-role').value = 'usuario';
    }
}

adminFormCancel.addEventListener('click', resetAdminForm);

function renderAdminUserList() {
    adminUserList.innerHTML = '';
    const allRegistered = [currentUserData, ...allUsers];

    allRegistered.forEach(user => {
        const item = document.createElement('div');
        item.className = 'admin-user-item';
        const roleClass = `role-${user.role}`;
        const isSelf = user.uid === auth.currentUser.uid;
        const isSuperAdmin = currentUserData.role === 'super_admin';
        const targetIsSuperAdmin = user.role === 'super_admin';
        const isDisabled = user.disabled === true;

        let actions = `<div class="user-actions">`;

        // Editar: solo super_admin puede editar a cualquiera
        if (isSuperAdmin) {
            actions += `<i class="fas fa-edit" onclick="startEditUser('${user.uid}')" style="color: var(--primary);" title="Editar"></i>`;
        }

        // Encender/Apagar: solo super_admin, no puede apagarse a sí mismo ni a otros super_admin
        if (isSuperAdmin && !isSelf && !targetIsSuperAdmin) {
            const powerColor = isDisabled ? '#f43f5e' : '#22c55e';
            const powerIcon = isDisabled ? 'fa-toggle-off' : 'fa-toggle-on';
            const powerTitle = isDisabled ? 'Activar usuario (ahora desactivado)' : 'Desactivar usuario (ahora activo)';
            actions += `<i class="fas ${powerIcon}" onclick="toggleUserDisabled('${user.uid}', ${isDisabled})" style="color: ${powerColor}; font-size: 20px;" title="${powerTitle}"></i>`;
        }

        // Borrar y resetear strikes: solo super_admin, no puede borrarse a sí mismo
        if (isSuperAdmin && !isSelf) {
            actions += `<i class="fas fa-trash-alt" onclick="deleteUser('${user.uid}')" style="color: #f43f5e;" title="Borrar"></i>`;
            if (user.strikes > 0 || user.banUntil) {
                actions += `<i class="fas fa-undo" onclick="resetStrikes('${user.uid}')" style="color: #10b981;" title="Resetear Faltas"></i>`;
            }
        }

        actions += `</div>`;

        const disabledBadge = isDisabled ? `<span class="role-badge" style="background:#f43f5e;">desactivado</span>` : '';
        const selfTag = isSelf ? ` <span style="font-size:12px;color:var(--text-secondary)">(tú)</span>` : '';
        const aliasBadge = (user.alias && user.alias.trim())
            ? ` <span style="font-size:12px;color:var(--primary-dark);">(${escapeHtml(user.alias.trim())})</span>`
            : '';

        item.innerHTML = `
            <div>
                <strong>${escapeHtml(user.name)}</strong>${selfTag}${aliasBadge}
                <span class="role-badge ${roleClass}">${escapeHtml(user.role)}</span>
                ${disabledBadge}
            </div>
            ${actions}
        `;
        if (isDisabled) item.style.opacity = '0.5';
        adminUserList.appendChild(item);
    });
}

window.startEditUser = (uid) => {
    const user = [currentUserData, ...allUsers].find(u => u.uid === uid);
    if (!user) return;

    editingUserId = uid;
    adminFormTitle.textContent = "Editando: " + user.name;
    adminFormSubmit.textContent = "Guardar Cambios";
    adminFormCancel.style.display = "block";

    document.getElementById('new-user-name').value = user.name;
    const aliasField = document.getElementById('new-user-alias');
    if (aliasField) aliasField.value = user.alias || '';
    const emailField = document.getElementById('new-user-email');
    emailField.value = '';
    emailField.required = false;
    emailField.disabled = true;
    emailField.style.display = 'none';
    document.getElementById('new-user-role').value = user.role;

    // Nadie puede ver el correo ni la contraseña de otro usuario.
    passwordContainer.style.display = "none";
    newUserPassword.required = false;
    newUserPassword.value = "";
    const resetBox = document.getElementById('edit-password-reset-box');
    const resetBtn = document.getElementById('btn-admin-send-reset');
    const privacyNote = document.getElementById('edit-privacy-note');
    const isSelf = auth.currentUser && uid === auth.currentUser.uid;
    if (resetBox) resetBox.style.display = 'block';
    if (privacyNote) {
        privacyNote.textContent = isSelf
            ? 'Por seguridad, la contraseña no se muestra. Puedes enviarte un enlace a tu correo para cambiarla:'
            : 'Por seguridad, nadie puede ver el correo ni la contraseña de otro usuario. Para cambiar su contraseña, debe pulsar «¿Has olvidado tu contraseña?» en el inicio.';
    }
    if (resetBtn) {
        resetBtn.style.display = isSelf ? 'block' : 'none';
    }
};

(function setupAdminResetButton() {
    const resetBtn = document.getElementById('btn-admin-send-reset');
    if (!resetBtn) return;
    resetBtn.addEventListener('click', async () => {
        if (!auth.currentUser || editingUserId !== auth.currentUser.uid || !auth.currentUser.email) return;
        const origHtml = resetBtn.innerHTML;
        resetBtn.disabled = true;
        resetBtn.textContent = 'Enviando enlace...';
        try {
            const res = await sendPasswordReset(auth.currentUser.email, { silent: true });
            showToast(res.message, 5000);
        } finally {
            resetBtn.disabled = false;
            resetBtn.innerHTML = origHtml;
        }
    });
})();


// ---- Crear cuentas sin cerrar la sesión del administrador (v3.4.15) ----
const APP_CHECK_SITE_KEY = '6LdyqYMsAAAAAPjGQD-PSjuIjarpCBXO-E-sw9sW';
async function createAccountWithoutLogout(email, password) {
    let sec;
    try {
        sec = firebase.app('Secondary');
    } catch (_) {
        sec = firebase.initializeApp(firebaseConfig, 'Secondary');
        try {
            if (typeof firebase.appCheck === 'function') {
                firebase.appCheck(sec).activate(new firebase.appCheck.ReCaptchaV3Provider(APP_CHECK_SITE_KEY), true);
            }
        } catch (eAc) { console.warn('App Check (segunda instancia):', eAc.message); }
    }
    const secAuth = sec.auth();
    try { await secAuth.setPersistence(firebase.auth.Auth.Persistence.NONE); } catch (_) { /* no crítico */ }
    const cred = await secAuth.createUserWithEmailAndPassword(email, password);
    const uid = cred.user.uid;
    try { await secAuth.signOut(); } catch (_) { /* no crítico */ }
    return uid;
}

// Método antiguo (solo si App Check bloquea el nuevo): cierra la sesión del admin y pide su contraseña.
async function createAccountLegacy(email, password) {
    const adminEmail = auth.currentUser.email;
    const adminPasswordInput = prompt(
        `Para crear el usuario "${email}", introduce tu contraseña de administrador para restaurar tu sesión:`
    );
    if (!adminPasswordInput) throw new Error('Creación cancelada.');
    isCreatingUser = true; // ignora la sesión momentánea de la cuenta nueva (ver onAuthStateChanged)
    const cred = await auth.createUserWithEmailAndPassword(email, password);
    const newUid = cred.user.uid;
    await auth.signOut();
    isCreatingUser = false;
    await auth.signInWithEmailAndPassword(adminEmail, adminPasswordInput);
    return newUid;
}

window.deleteUser = async (uid) => {
    if (!confirm("¿Seguro que quieres borrar este usuario? Se eliminará su cuenta de acceso permanentemente.")) return;
    try {
        // 1. Marca de "cuenta eliminada": impide que la cuenta de acceso (si sigue viva) vuelva a crear su ficha
        await db.collection("deletedUsers").doc(uid).set({
            uid: uid,
            deletedBy: currentUserData ? currentUserData.uid : null,
            deletedAt: firebase.firestore.FieldValue.serverTimestamp()
        });

        // 2. Borrar la ficha de Firestore
        await db.collection("users").doc(uid).delete();

        // 3. Borrar la cuenta de Firebase Auth con la Cloud Function 'deleteAuthUser' (si está desplegada)
        let authDeleted = false;
        try {
            if (typeof firebase.functions === 'function') {
                await firebase.functions().httpsCallable('deleteAuthUser')({ uid });
                authDeleted = true;
            }
        } catch (fnErr) {
            console.warn("Cloud Function 'deleteAuthUser' no disponible:", fnErr);
        }

        if (authDeleted) {
            alert("Usuario eliminado por completo (ficha y cuenta de acceso).");
        } else {
            alert("Usuario eliminado de la app.\nSu cuenta de acceso sigue en Firebase, pero ya NO puede entrar: verá \"Cuenta eliminada\".\nSi quieres quitarla del todo, bórrala en Firebase → Authentication → Usuarios.");
        }
    } catch (e) {
        alert("Error: " + e.message);
    }
};

window.toggleUserDisabled = async (uid, currentlyDisabled) => {
    const action = currentlyDisabled ? 'activar' : 'desactivar';
    if (!confirm(`¿Seguro que quieres ${action} este usuario?`)) return;
    try {
        await db.collection("users").doc(uid).update({
            disabled: !currentlyDisabled,
            status: "offline"
        });
        showToast(currentlyDisabled ? "✅ Usuario activado" : "🔒 Usuario desactivado");
        renderAdminUserList();
    } catch (e) {
        console.error("Error al cambiar estado del usuario:", e);
        alert("Error: " + e.message);
    }
};

window.resetStrikes = async (uid) => {
    if (!confirm("¿Deseas resetear las faltas y el ban de este usuario?")) return;
    try {
        await db.collection("users").doc(uid).update({
            strikes: 0,
            banUntil: null
        });
        alert("Faltas reseteadas con éxito.");
    } catch (e) {
        alert("Error: " + e.message);
    }
};

adminCreateForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = document.getElementById('new-user-name').value.trim();
    const aliasField = document.getElementById('new-user-alias');
    const alias = aliasField ? aliasField.value.trim() : '';
    const email = document.getElementById('new-user-email').value.trim();
    const password = newUserPassword.value;
    const role = document.getElementById('new-user-role').value;

    try {
        if (editingUserId) {
            // V2 FIX: Only update name, alias and role — never store or touch passwords.
            const updateData = { name: name, alias: alias, role: role };
            await db.collection("users").doc(editingUserId).update(updateData);
            if (currentUserData && editingUserId === currentUserData.uid) {
                currentUserData.name = name;
                currentUserData.alias = alias;
                currentUserData.role = role;
                showChatScreen();
            }
            alert("Usuario actualizado");
        } else {
            // v3.4.15: la cuenta se crea con una SEGUNDA instancia de Firebase, así tu sesión
            // de administrador nunca se cierra y ya no hace falta escribir tu contraseña.
            let newUid;
            try {
                newUid = await createAccountWithoutLogout(email, password);
            } catch (e1) {
                // Plan B: si App Check bloquea la segunda instancia, se usa el método antiguo (pide contraseña)
                if (/app-check|appcheck/i.test((e1.code || '') + ' ' + (e1.message || ''))) {
                    newUid = await createAccountLegacy(email, password);
                } else {
                    throw e1;
                }
            }

            // Nunca se guarda ni el correo en texto plano ni la contraseña en Firestore.
            try {
                const emailHash = await sha256Hex(email);
                const newUserDoc = {
                    uid: newUid,
                    emailHash: emailHash,
                    name: name,
                    role: role,
                    status: "offline",
                    phoneNumber: await generateUniquePhoneNumber(),
                    lastSeen: firebase.firestore.FieldValue.serverTimestamp()
                };
                if (alias) newUserDoc.alias = alias;
                await db.collection("users").doc(newUid).set(newUserDoc);
            } catch (e2) {
                throw new Error("La cuenta de acceso se creó, pero no se pudo guardar su ficha (" + e2.message + "). Bórrala en Firebase → Authentication → Usuarios y vuelve a crearla.");
            }
            alert("Usuario registrado con éxito.");
        }
        resetAdminForm();
    } catch (err) {
        console.error("Error completo en Admin Panel:", err);
        // Por si el método antiguo dejó abierta la sesión de la cuenta nueva
        isCreatingUser = false;
        if (auth.currentUser && currentUserData && auth.currentUser.uid !== currentUserData.uid) {
            try { await auth.signOut(); } catch (e3) { /* nada más que hacer */ }
        }
        if (err.code === 'auth/too-many-requests') {
            alert("⚠️ BLOQUEO TEMPORAL DE FIREBASE:\nHas realizado demasiadas solicitudes de creación de usuario seguidas.\n\nPor seguridad, Firebase ha bloqueado tu IP unos minutos. Espera 5-10 minutos e inténtalo de nuevo, o prueba a cambiar de red (datos móviles).");
        } else {
            alert("Error: " + err.message);
        }
    }
});

// --- Chat Listeners ---

function setupUsersListener() {
    unsubscribeUsers = db.collection("users").onSnapshot((snapshot) => {
        const prevTypingAt = new Map(allUsers.map(u => [u.uid, u.typingAt]));
        allUsers = [];
        snapshot.forEach(doc => {
            if (doc.id !== auth.currentUser.uid) {
                const u = sanitizeUserObject(doc.id, doc.data());
                allUsers.push(u);
                // Feature 1: no dependemos del reloj del otro dispositivo; anotamos CUÁNDO
                // vimos cambiar su typingAt y lo damos por vigente unos segundos.
                if (u.typingTo && prevTypingAt.has(u.uid) && u.typingAt !== prevTypingAt.get(u.uid)) {
                    typingSeenAt[u.uid] = Date.now();
                }
            } else {
                const nextSelf = sanitizeUserObject(doc.id, doc.data());
                currentUserData = nextSelf;
                // v3.4.21: aplicar bloqueo / desactivación y desbloqueo en tiempo real
                const liveBlock = getBlockInfo(currentUserData);
                if (liveBlock) {
                    showAccountBlocked(liveBlock, false);
                } else if (isAccountBlocked) {
                    hideAccountBlocked();
                }
            }
        });
        renderContacts();
        // Antes se re-suscribían los grupos en CADA cambio de presencia (muy pesado,
        // y con el indicador de escritura habría sido peor). Una sola vez basta:
        // el listener de grupos ya es en vivo.
        if (!groupsListenerActive) {
            groupsListenerActive = true;
            setupGroupsListener();
        }
        if (activeChatUser && !activeChatUser.isGroup) {
            const updatedActive = allUsers.find(u => u.uid === activeChatUser.uid);
            if (updatedActive) {
                activeChatUser = updatedActive;
                updateHeaderStatus();
            }
        }
        if (adminModal.classList.contains('active')) renderAdminUserList();
    });
}

function setupGroupsListener() {
    if (unsubscribeGroups) unsubscribeGroups();
    unsubscribeGroups = db.collection("groups")
        .where("members", "array-contains", auth.currentUser.uid)
        .onSnapshot((snapshot) => {
            allGroups = [];
            snapshot.forEach(doc => {
                const data = doc.data() || {};
                if (data.isContactInvite === true) return; // restos de la v3.4.22 (invitaciones): se ignoran
                allGroups.push({ uid: doc.id, ...data, isGroup: true });
            });
            // Keep the group-messages listener (in setupMessagesListener) in sync
            // with the current list of groups the user belongs to.
            if (typeof window._resubscribeGroupMessages === 'function') {
                window._resubscribeGroupMessages();
            }
            renderContacts();
            if (activeChatUser && activeChatUser.isGroup) {
                const updatedActive = allGroups.find(g => g.uid === activeChatUser.uid);
                if (updatedActive) {
                    activeChatUser = updatedActive;
                    updateHeaderStatus();
                    renderPinnedBar();
                }
            }
        });
}

function updateHeaderStatus() {
    if (!activeChatUser) return;
    if (activeChatUser.isSelfNotes) {
        chatStatus.classList.remove('online');
        chatStatus.textContent = 'Solo tú ves esto';
        return;
    }

    // Feature 1: indicador de escritura
    const typingText = getTypingText(activeChatUser);
    if (typingText) {
        chatStatus.classList.add('online');
        chatStatus.innerHTML = `<span class="typing-inline">${escapeHtml(typingText)}<span class="typing-dots"><span></span><span></span><span></span></span></span>`;
        return;
    }

    if (activeChatUser.isGroup) {
        chatStatus.textContent = `${activeChatUser.members.length} miembros`;
        chatStatus.classList.remove('online');
        return;
    }

    if (isUserOnline(activeChatUser)) {
        chatStatus.innerHTML = `<span class="status-dot"></span> en línea`;
        chatStatus.classList.add('online');
    } else {
        chatStatus.classList.remove('online');
        if (activeChatUser.lastSeen) {
            const date = activeChatUser.lastSeen.toDate();
            const now = new Date();
            const diffMs = now - date;
            const diffMins = Math.floor(diffMs / 60000);

            let timeStr;
            if (diffMins < 1) {
                timeStr = 'hace un momento';
            } else {
                const hh = date.getHours().toString().padStart(2, '0');
                const mm = date.getMinutes().toString().padStart(2, '0');
                const isToday = date.toDateString() === now.toDateString();
                const yesterday = new Date(now); yesterday.setDate(now.getDate() - 1);
                const isYesterday = date.toDateString() === yesterday.toDateString();

                if (isToday) timeStr = `hoy a las ${hh}:${mm}`;
                else if (isYesterday) timeStr = `ayer a las ${hh}:${mm}`;
                else timeStr = `${date.getDate()}/${date.getMonth() + 1} a las ${hh}:${mm}`;
            }
            chatStatus.textContent = `última vez ${timeStr}`;
        } else {
            chatStatus.textContent = 'desconectado';
        }
    }
}

function setupMessagesListener() {
    // IMPORTANT: Firestore rules restrict message reads to: sender, receiver, or group member.
    // A single global query (orderBy only) would be rejected with permission-denied as soon as
    // it hits any message that isn't ours. So we run THREE separate queries (sent / received /
    // group messages) and merge them client-side. No orderBy is used (avoids needing composite
    // indexes) — sorting happens locally instead.
    const uid = auth.currentUser.uid;
    let sentMsgs = {};
    let receivedMsgs = {};
    let groupMsgs = {};
    let groupUnsubs = [];

    function handleNewMessage(msg, msgTime, isNew) {
        // v3.4.20: un mensaje programado de otra persona no suena ni avisa hasta su hora
        if (typeof msg.scheduledFor === 'number' && msg.scheduledFor > Date.now() && msg.senderId !== uid) return;
        // Detect Incoming Call
        if (msg.type === 'call' && msg.receiverId === uid && !msg.groupId) {
            const thirtySecondsAgo = Date.now() - 30000;
            if (msgTime > thirtySecondsAgo && isNew) {
                handleIncomingCall(msg);
            }
        }

        // Browser notification for new messages (not from self, not calls)
        if (isNew && msg.senderId !== uid && msg.type !== 'call') {
            const isDirectToMe = !msg.groupId && msg.receiverId === uid;
            const isGroupWithMe = msg.groupId && allGroups.some(g => g.uid === msg.groupId);

            if (isDirectToMe || isGroupWithMe) {
                playNotificationSound();
                const chatIsOpen = activeChatUser && (
                    activeChatUser.uid === msg.senderId ||
                    (activeChatUser.isGroup && activeChatUser.uid === msg.groupId)
                );

                if (chatIsOpen && document.visibilityState === 'visible') {
                    readMessageIds.add(msg.id);
                    db.collection("messages").doc(msg.id).update({
                        readBy: firebase.firestore.FieldValue.arrayUnion(uid)
                    });
                } else {
                    sendBrowserNotification(msg);
                }
            }
        }
    }

    let pendingScheduled = [];
    function mergeAndRender() {
        const everything = Object.values({ ...sentMsgs, ...receivedMsgs, ...groupMsgs });
        const nowMs = Date.now();
        const isSched = (m) => typeof m.scheduledFor === 'number';
        // v3.4.20: los mensajes programados de otros no se ven hasta su hora (y si se cancelan, nunca)
        const merged = everything.filter(m => !(isSched(m) && m.senderId !== uid && (m.scheduledFor > nowMs || m.isDeleted)));
        pendingScheduled = everything.filter(m => isSched(m) && m.scheduledFor > nowMs && !m.isDeleted);
        merged.sort((a, b) => {
            const ta = a.timestamp && typeof a.timestamp.toMillis === 'function' ? a.timestamp.toMillis() : 0;
            const tb = b.timestamp && typeof b.timestamp.toMillis === 'function' ? b.timestamp.toMillis() : 0;
            return ta - tb;
        });
        allMessages = merged;
        markDelivered();

        allMessages.forEach(msg => {
            if (msg.readBy && msg.readBy.includes(uid)) {
                readMessageIds.add(msg.id);
            }
        });

        renderContacts();
        if (activeChatUser) renderMessages();
        refreshGameFull();
    }

    function processSnapshot(snapshot, bucket) {
        snapshot.docChanges().forEach(change => {
            const msg = { id: change.doc.id, ...change.doc.data() };
            if (change.type === 'removed') {
                delete bucket[msg.id];
                return;
            }
            bucket[msg.id] = msg;

            if (change.type === 'added') {
                const msgTime = msg.timestamp ? msg.timestamp.toMillis() : Date.now();
                const isNew = msgTime > listenerStartTime;
                handleNewMessage(msg, msgTime, isNew);
            }
        });
        mergeAndRender();
    }

    // Query 1: messages I sent
    const unsubSent = db.collection("messages")
        .where("senderId", "==", uid)
        .onSnapshot(snap => processSnapshot(snap, sentMsgs),
            err => console.error("Error en listener (enviados):", err));

    // Query 2: messages sent to me directly
    const unsubReceived = db.collection("messages")
        .where("receiverId", "==", uid)
        .onSnapshot(snap => processSnapshot(snap, receivedMsgs),
            err => console.error("Error en listener (recibidos):", err));

    // Query 3: group messages — re-subscribed whenever the group list changes
    function resubscribeGroupMessages() {
        groupUnsubs.forEach(u => u());
        groupUnsubs = [];
        groupMsgs = {};

        const myGroupIds = allGroups.map(g => g.uid);
        if (myGroupIds.length === 0) {
            mergeAndRender();
            return;
        }
        // Una consulta por grupo con "==": así las reglas de Firestore pueden comprobar que eres miembro
        // de ESE grupo (con "in" no pueden demostrarlo y rechazarían la consulta entera).
        myGroupIds.forEach(gid => {
            const unsub = db.collection("messages")
                .where("groupId", "==", gid)
                .onSnapshot(snap => processSnapshot(snap, groupMsgs),
                    err => console.error("Error en listener (grupo " + gid + "):", err));
            groupUnsubs.push(unsub);
        });
    }
    resubscribeGroupMessages();

    // Expose so group creation/joins can refresh the group message subscriptions
    window._resubscribeGroupMessages = resubscribeGroupMessages;

    const schedTimer = setInterval(() => {
        const nowMs = Date.now();
        const due = pendingScheduled.filter(m => m.scheduledFor <= nowMs);
        if (!due.length) return;
        due.forEach(m => {
            if (m.senderId !== uid) handleNewMessage(m, m.scheduledFor, m.scheduledFor > listenerStartTime);
            else if (!m.groupId && m.receiverId === uid) notifySelfReminder(m); // recordatorio en "Notas para mí"
        });
        mergeAndRender();
    }, 5000);

    unsubscribeMessages = () => {
        clearInterval(schedTimer);
        unsubSent();
        unsubReceived();
        groupUnsubs.forEach(u => u());
    };
}

// --- Browser Notifications ---
function requestNotificationPermission() {
    if ('Notification' in window && Notification.permission === 'default') {
        Notification.requestPermission();
    }
}

function sendBrowserNotification(msg) {
    if (!('Notification' in window) || Notification.permission !== 'granted') return;
    if (document.visibilityState === 'visible') return; // Only when tab is hidden

    const sender = allUsers.find(u => u.uid === msg.senderId);
    const senderName = sender ? getDisplayName(sender) : 'Alguien';

    let body = msg.text;
    if (msg.type === 'image') body = '📷 Imagen';
    if (msg.type === 'file') body = '📎 Archivo';

    const notification = new Notification(`💬 ${senderName} te ha escrito`, {
        body: body,
        icon: getAvatarUrl(sender || { name: senderName }, '00a884', 64),
        badge: `https://ui-avatars.com/api/?name=SEK&background=00a884&color=fff&size=32`,
        tag: msg.senderId // Agrupa notificaciones del mismo usuario
    });

    notification.onclick = () => {
        window.focus();
        notification.close();
        if (msg.groupId) {
            const grp = allGroups.find(g => g.uid === msg.groupId);
            if (grp) openChatWith(grp);
        } else if (sender) {
            openChatWith(sender);
        }
    };

    // Auto-cerrar a los 5 segundos
    setTimeout(() => notification.close(), 5000);
}

loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
        await auth.signInWithEmailAndPassword(emailInput.value.trim(), passwordInput.value);
    } catch (e) {
        errorMessage.textContent = "Error: " + e.message;
        errorMessage.classList.add('show');
    }
});

// --- Password Reset ---
function showResetStatus(text, isError = false) {
    if (!forgotPasswordBtn || !forgotPasswordBtn.parentElement) return;
    let statusEl = document.getElementById('reset-password-status');
    if (!statusEl) {
        statusEl = document.createElement('div');
        statusEl.id = 'reset-password-status';
        forgotPasswordBtn.parentElement.appendChild(statusEl);
    }
    statusEl.className = 'reset-status ' + (isError ? 'error' : 'success');
    statusEl.textContent = text;
}

if (forgotPasswordBtn) {
    forgotPasswordBtn.addEventListener('click', async (e) => {
        e.preventDefault();

        // Use the email already typed in the login form, or ask inline
        const email = emailInput.value.trim();
        if (!email) {
            const existingBox = document.getElementById('reset-email-box');
            if (existingBox) { existingBox.remove(); return; }

            const box = document.createElement('div');
            box.id = 'reset-email-box';
            box.style.cssText = 'margin-top:10px; display:flex; gap:8px; align-items:center;';
            box.innerHTML = `
                <input type="email" id="reset-email-input" placeholder="Tu correo electrónico"
                    style="flex:1; padding:8px 12px; border-radius:8px; border:1px solid var(--border-color); background:var(--input-bg); color:var(--text-primary); font-size:14px;">
                <button type="button" id="reset-email-send" class="btn-login" style="padding:8px 14px; font-size:13px;">Enviar</button>
            `;
            forgotPasswordBtn.parentElement.appendChild(box);
            const resetInput = document.getElementById('reset-email-input');
            const resetSendBtn = document.getElementById('reset-email-send');
            resetInput.focus();

            const submitInlineReset = async () => {
                const val = resetInput.value.trim();
                if (!val) {
                    showResetStatus('Introduce tu correo electrónico.', true);
                    resetInput.focus();
                    return;
                }
                resetSendBtn.disabled = true;
                resetSendBtn.textContent = 'Enviando...';
                const res = await sendPasswordReset(val, { silent: true });
                showResetStatus(res.message, !res.ok);
                if (res.ok) box.remove();
                else {
                    resetSendBtn.disabled = false;
                    resetSendBtn.textContent = 'Enviar';
                }
            };

            resetSendBtn.addEventListener('click', submitInlineReset);
            resetInput.addEventListener('keydown', (ev) => {
                if (ev.key === 'Enter') {
                    ev.preventDefault();
                    ev.stopPropagation();
                    submitInlineReset();
                }
            });
            return;
        }
        const res = await sendPasswordReset(email, { silent: true });
        showResetStatus(res.message, !res.ok);
    });
}

async function sendPasswordReset(email, options = {}) {
    const cleanEmail = String(email || '').trim();
    if (!cleanEmail) {
        const msg = 'Introduce un correo electrónico válido.';
        if (!options.silent) alert(msg);
        return { ok: false, message: msg };
    }
    try {
        await auth.sendPasswordResetEmail(cleanEmail);
        const msg = `Si el correo "${cleanEmail}" está registrado, recibirás un enlace para restablecer tu contraseña. Revisa también tu carpeta de SPAM.`;
        if (!options.silent) alert(msg);
        return { ok: true, message: msg };
    } catch (e) {
        console.error("Error al enviar correo de recuperación:", e);
        let msg;
        if (e.code === 'auth/user-not-found') {
            msg = "Este correo no está registrado en el sistema.";
        } else if (e.code === 'auth/invalid-email') {
            msg = "El formato del correo introducido no es válido.";
        } else if (e.code === 'auth/too-many-requests') {
            msg = "Demasiados intentos seguidos. Espera unos minutos e inténtalo de nuevo.";
        } else if (e.code === 'auth/network-request-failed') {
            msg = "Sin conexión a internet. Comprueba tu red e inténtalo de nuevo.";
        } else {
            msg = "Error al enviar el correo de recuperación: " + e.message;
        }
        if (!options.silent) alert(msg);
        return { ok: false, message: msg };
    }
}

// El icono de cerrar sesion es una imagen: Enter/Espacio tambien lo activan (teclado)
btnLogout.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); btnLogout.click(); }
});
btnLogout.addEventListener('click', async () => {
    await updateUserStatus("offline");
    auth.signOut();
});

// --- Render Chat ---

function renderContacts(filter = '') {
    contactList.innerHTML = '';
    let combined = [...allGroups, ...allUsers];

    const getLatestTimestamp = (entity) => {
        if (!auth.currentUser) return 0;
        const isGroup = entity.isGroup;
        const chatNotes = allMessages.filter(m =>
            isGroup ? (m.groupId === entity.uid) :
                ((m.senderId === auth.currentUser.uid && m.receiverId === entity.uid) ||
                 (m.senderId === entity.uid && m.receiverId === auth.currentUser.uid))
        );
        if (chatNotes.length > 0) {
            const last = chatNotes[chatNotes.length - 1];
            if (last.timestamp) {
                return typeof last.timestamp.toMillis === 'function' ? last.timestamp.toMillis() : Date.now();
            }
            return Date.now();
        }
        return 0;
    };

    const pinnedIds = currentUserData && currentUserData.pinnedChats ? currentUserData.pinnedChats : [];

    combined = combined.filter(u => {
        if (pinnedIds.includes(u.uid)) return true;
        if (filter) {
            const nameToSearch = u.isGroup ? u.name : getDisplayName(u);
            return String(nameToSearch || '').toLowerCase().includes(filter);
        }
        return getLatestTimestamp(u) > 0 || !!getDraft(u.uid);
    });

    combined.sort((a, b) => {
        const aPinned = pinnedIds.includes(a.uid);
        const bPinned = pinnedIds.includes(b.uid);
        if (aPinned && !bPinned) return -1;
        if (!aPinned && bPinned) return 1;
        return getLatestTimestamp(b) - getLatestTimestamp(a);
    });

    // v3.4.24: "Notas para mí" siempre arriba (chat contigo mismo)
    const notesE = selfNotesEntity();
    const fl = String(filter || '').toLowerCase();
    if (notesE && (!fl || 'notas para mí'.includes(fl) || 'notas para mi'.includes(fl))) combined.unshift(notesE);

    combined.forEach(entity => {
        const isGroup = entity.isGroup;
        const isPinned = !entity.isSelfNotes && pinnedIds.includes(entity.uid);

        const chatNotes = allMessages.filter(m =>
            isGroup ? (m.groupId === entity.uid) :
                ((m.senderId === auth.currentUser.uid && m.receiverId === entity.uid) ||
                    (m.senderId === entity.uid && m.receiverId === auth.currentUser.uid))
        );
        let lastText = isGroup ? "Grupo creado" : (entity.isSelfNotes ? "Apunta aquí lo que quieras" : "Haz clic para chatear"), lastTime = "";
        if (chatNotes.length > 0) {
            const last = chatNotes[chatNotes.length - 1];
            lastTime = last.time;
            if (last.type === 'audio') lastText = '🎤 Audio';
            else if (last.type === 'image') lastText = '📷 Imagen';
            else if (last.type === 'file') lastText = '📎 Archivo';
            else if (last.type === 'call') lastText = '📞 Llamada';
            else lastText = escapeHtml(last.text); // XSS fix: escape user-generated text
        }
        if (chatNotes.length > 0) {
            const lm = chatNotes[chatNotes.length - 1];
            if (lm.type === 'game') lastText = '🎮 Juego';
            else if (!lm.isDeleted && typeof lm.scheduledFor === 'number' && lm.scheduledFor > Date.now() && lm.senderId === auth.currentUser.uid) lastText = '⏰ Programado: ' + lastText;
        }
        const draftTxt = getDraft(entity.uid);
        if (draftTxt && !(activeChatUser && activeChatUser.uid === entity.uid)) lastText = '<span class="draft-tag">Borrador:</span> ' + escapeHtml(draftTxt.replace(/\s+/g, ' ').slice(0, 60));
        const typingTxt = getTypingText(entity);
        if (typingTxt) lastText = `<span class="typing-inline">${escapeHtml(typingTxt)}...</span>`;

        const item = document.createElement('div');
        item.className = 'contact-item' + (isPinned ? ' pinned' : '');
        if (activeChatUser && activeChatUser.uid === entity.uid) item.classList.add('active');

        const avatar = entity.isSelfNotes ? NOTES_AVATAR : isGroup ?
            `https://ui-avatars.com/api/?name=${encodeURIComponent(entity.name)}&background=6366f1&color=fff` :
            getAvatarUrl(entity, 'random', 100);

        const indicator = (!isGroup && !entity.isSelfNotes && isUserOnline(entity)) ? '<div class="online-indicator"></div>' : '';
        const roleClass = `role-${entity.role}`;
        const entityDisplayName = escapeHtml(isGroup ? entity.name : getDisplayName(entity));
        const safeRole = escapeHtml(entity.role || '');
        const badge = !isGroup && entity.role ? `<span class="role-badge ${roleClass}">${safeRole}</span>` : '';

        const unreadCount = getUnreadCount(entity);
        const unreadBadge = unreadCount > 0 ? `<span class="unread-badge">${unreadCount}</span>` : '';

        let contactStatusHtml = '';
        if (!isGroup) {
            if (entity.isSelfNotes) {
                contactStatusHtml = `<span class="contact-status offline-text">Solo tú lo ves</span>`;
            } else if (isUserOnline(entity)) {
                contactStatusHtml = `<span class="contact-status online-text">en línea</span>`;
            } else if (entity.lastSeen) {
                const d = entity.lastSeen.toDate ? entity.lastSeen.toDate() : new Date(entity.lastSeen);
                const now = new Date();
                const hh = d.getHours().toString().padStart(2, '0');
                const mm = d.getMinutes().toString().padStart(2, '0');
                const isToday = d.toDateString() === now.toDateString();
                const yesterday = new Date(now); yesterday.setDate(now.getDate() - 1);
                const isYesterday = d.toDateString() === yesterday.toDateString();
                let timeStr;
                if (isToday) timeStr = `hoy a las ${hh}:${mm}`;
                else if (isYesterday) timeStr = `ayer a las ${hh}:${mm}`;
                else timeStr = `${d.getDate()}/${d.getMonth() + 1} a las ${hh}:${mm}`;
                contactStatusHtml = `<span class="contact-status offline-text">última vez ${timeStr}</span>`;
            } else {
                contactStatusHtml = `<span class="contact-status offline-text">desconectado</span>`;
            }
        } else {
            contactStatusHtml = `<span class="contact-status offline-text">${entity.members ? entity.members.length + ' miembros' : 'Grupo'}</span>`;
        }

        item.innerHTML = `
            ${indicator}
            <img src="${avatar}">
            <div class="contact-info">
                <div class="contact-name-time">
                    <span class="contact-name">${entityDisplayName}${(!isGroup && !entity.isSelfNotes && isBirthdayToday(entity)) ? ' 🎂' : ''} ${badge}</span>
                    <div style="display: flex; align-items: center;">
                        <span class="contact-time">${lastTime}</span>
                        ${entity.isSelfNotes ? '' : `<i class="fas fa-thumbtack btn-pin ${isPinned ? 'active' : ''}" data-id="${entity.uid}" title="${isPinned ? 'Desfijar' : 'Fijar'} chat"></i>`}
                    </div>
                </div>
                <div class="contact-status-row">${contactStatusHtml}</div>
                <div class="contact-message-row">
                    <div class="contact-message">${lastText}</div>
                    ${unreadBadge}
                </div>
            </div>`;

        // Handle Pin Toggle
        const pinBtn = item.querySelector('.btn-pin');
        if (pinBtn) pinBtn.addEventListener('click', (e) => {
            e.stopPropagation(); // Prevents opening the chat
            togglePin(entity.uid);
        });

        item.addEventListener('click', () => {
            openChatWith(entity);
            item.classList.add('active');
        });
        contactList.appendChild(item);
    });
    renderBirthdayBanner();
}

async function togglePin(entityId) {
    if (!currentUserData) return;

    let pinned = currentUserData.pinnedChats || [];
    if (pinned.includes(entityId)) {
        pinned = pinned.filter(id => id !== entityId);
    } else {
        pinned.push(entityId);
    }

    try {
        await db.collection("users").doc(auth.currentUser.uid).update({
            pinnedChats: pinned
        });
        // Listener will trigger renderContacts automatically
    } catch (e) {
        console.error("Error toggling pin:", e);
    }
}

function renderMessages() {
    // Se recuerda el scroll: cada tick/reacción nueva provoca un re-render y antes
    // te devolvía siempre al final aunque estuvieras leyendo mensajes antiguos.
    const prevTop = chatMessages.scrollTop;
    const nearBottom = (chatMessages.scrollHeight - chatMessages.scrollTop - chatMessages.clientHeight) < 160;
    Array.from(chatMessages.children).forEach(c => { if (c.id !== 'welcome-message') c.remove(); });
    renderPinnedBar();
    if (!activeChatUser) return;
    const chatChanged = lastRenderedChatUid !== activeChatUser.uid;
    lastRenderedChatUid = activeChatUser.uid;

    const messagesToShow = activeChatUser.isGroup ?
        allMessages.filter(m => m.groupId === activeChatUser.uid) :
        allMessages.filter(m => (m.senderId === auth.currentUser.uid && m.receiverId === activeChatUser.uid) || (m.senderId === activeChatUser.uid && m.receiverId === auth.currentUser.uid));

    messagesToShow.forEach(msg => {
        const el = document.createElement('div');
        const isMine = msg.senderId === auth.currentUser.uid;
        el.className = `message ${isMine ? 'sent' : 'received'}`;
        el.dataset.id = msg.id;
        if (isStarredMsg(msg.id)) el.classList.add('is-starred');

        // Is message deleted?
        if (msg.isDeleted) {
            el.innerHTML = `<span class="deleted-msg"><i class="fas fa-ban"></i> Este mensaje fue eliminado</span>`;
            chatMessages.appendChild(el);
            return; // Skip normal rendering
        }

        let senderName = "";
        if (activeChatUser.isGroup && !isMine) {
            const sender = allUsers.find(u => u.uid === msg.senderId);
            // V3 FIX: escape sender name before inserting into innerHTML
            const safeName = escapeHtml(sender ? getDisplayName(sender) : 'Usuario');
            senderName = `<div style="font-size: 10px; color: var(--primary); font-weight: bold; margin-bottom: 4px;">${safeName}</div>`;
        }
        
        // Render Reply Context
        let replyHtml = '';
        if (msg.replyTo) {
            // V3 FIX: escape reply author name and text before inserting into innerHTML
            const safeReplySender = escapeHtml(msg.replyTo.senderName);
            const safeReplyText = escapeHtml(msg.replyTo.text);
            replyHtml = `
            <div class="reply-preview">
                <span class="reply-sender">${safeReplySender}</span>
                <div class="reply-text">${safeReplyText}</div>
            </div>`;
        }
        
        // Render Edited Tag
        const editedHtml = msg.isEdited ? `<span class="edited-tag">(editado)</span>` : '';

        // Options Menu (Only for my messages)
        let optionsHtml = '';
        if (isMine && msg.type === 'text') {
            optionsHtml = `
            <i class="fas fa-chevron-down message-options-btn" onclick="toggleMessageOptions('${msg.id}', event)"></i>
            <div class="options-menu" id="options-${msg.id}">
                <div class="options-menu-item" onclick="startEditingMessage('${msg.id}')"><i class="fas fa-pen"></i> Editar</div>
                <div class="options-menu-item danger" onclick="deleteMessage('${msg.id}')"><i class="fas fa-trash"></i> Eliminar para todos</div>
            </div>
            `;
        } else if (isMine) { // non-text but mine
             optionsHtml = `
            <i class="fas fa-chevron-down message-options-btn" onclick="toggleMessageOptions('${msg.id}', event)"></i>
            <div class="options-menu" id="options-${msg.id}">
                <div class="options-menu-item danger" onclick="deleteMessage('${msg.id}')"><i class="fas fa-trash"></i> Eliminar para todos</div>
            </div>
            `;
        }

        if (msg.type === 'call') {
            // 'call' messages use fixed text generated by the app, no user input.
            el.innerHTML = `${senderName}<i class="fas fa-video" style="margin-right:8px;"></i> ${escapeHtml(msg.text)}<span class="time">${msg.time}</span>`;
            el.style.backgroundColor = 'var(--primary)';
            el.style.cursor = 'pointer';
            el.onclick = () => {
                const caller = allUsers.find(u => u.uid === msg.senderId) || currentUserData;
                startCall(msg.audioOnly || false, true, caller);
            };
        } else if (msg.type === 'audio') {
            if (msg.audioId) {
                // Nota de voz nueva: se descarga solo al pulsar "Escuchar" (el historial no pesa)
                el.innerHTML = `${replyHtml}${senderName}<div class="voice-message-bubble"><button type="button" class="voice-play-btn" data-audio-id="${escapeHtml(msg.audioId)}"><i class="fas fa-play"></i> Escuchar nota de voz</button></div><span class="time">${msg.time}</span>${optionsHtml}`;
                const playBtn = el.querySelector('.voice-play-btn');
                if (playBtn) playBtn.addEventListener('click', () => loadAndPlayAudio(msg.audioId, playBtn));
            } else {
                // Audios antiguos: solo se aceptan URLs https o audio embebido
                const rawAudio = typeof msg.text === 'string' ? msg.text : '';
                const safeAudioUrl = (rawAudio.startsWith('https://') || rawAudio.startsWith('data:audio/')) ? rawAudio : '';
                el.innerHTML = `${replyHtml}${senderName}<div class="voice-message-bubble"><i class="fas fa-microphone"></i><audio controls></audio></div><span class="time">${msg.time}</span>${optionsHtml}`;
                const legacyAudio = el.querySelector('audio');
                if (legacyAudio && safeAudioUrl) legacyAudio.src = safeAudioUrl;
            }
        } else if (msg.type === 'poll' && msg.poll && Array.isArray(msg.poll.options)) {
            el.innerHTML = `${replyHtml}${senderName}<div class="poll-box"><div class="poll-q"></div><div class="poll-opts"></div><div class="poll-total"></div></div><span class="time">${msg.time}</span>${optionsHtml}`;
            buildPollBox(el.querySelector('.poll-box'), msg);
        } else if (msg.type === 'game' && msg.game) {
            el.innerHTML = `${replyHtml}${senderName}<div class="game-box"></div><span class="time">${msg.time}</span>${optionsHtml}`;
            buildGameBox(el.querySelector('.game-box'), msg);
        } else if (msg.type === 'image') {
           const safeImgUrl = msg.text.startsWith('https://') ? msg.text : '';
           el.innerHTML = `${replyHtml}${senderName}<img src="${escapeHtml(safeImgUrl)}" style="max-width:100%; border-radius:10px; cursor:pointer;" onclick="window.open('${escapeHtml(safeImgUrl)}', '_blank')"><span class="time">${msg.time}</span>${optionsHtml}`;
        } else if (msg.type === 'file') {
           const safeFileUrl = msg.text.startsWith('https://') ? msg.text : '';
           el.innerHTML = `${replyHtml}${senderName}<div class="file-attachment"><i class="fas fa-file-alt"></i> <a href="${escapeHtml(safeFileUrl)}" target="_blank" style="color:white; text-decoration:underline;">Ver archivo adjunto</a></div><span class="time">${msg.time}</span>${optionsHtml}`;
        } else {
            // V3 FIX: text messages from users MUST be escaped to prevent XSS.
            // Los saltos de línea se escriben DESPUÉS de escapar, así que no abren la puerta a HTML ajeno.
            if (msg.sticker === true && STICKERS.includes(msg.text)) {
                // v3.4.15: sticker = emoji grande sin burbuja (solo los de la lista, nunca texto libre)
                el.classList.add('sticker-msg');
                el.innerHTML = `${replyHtml}${senderName}<span class="sticker-big">${escapeHtml(msg.text)}</span><span class="time">${msg.time}</span>${optionsHtml}`;
            } else {
                if (isEmojiOnly(msg.text)) el.classList.add('emoji-only');
                const safeText = escapeHtml(msg.text).replace(/\r?\n/g, '<br>');
                const fwdHtml = msg.forwarded === true ? '<div class="fwd-tag"><i class="fas fa-share"></i> Reenviado</div>' : '';
                el.innerHTML = `${replyHtml}${senderName}${fwdHtml}${safeText}${editedHtml}<span class="time">${msg.time}</span>${optionsHtml}`;
            }
        }
        
        // v3.4.9: ticks de lectura (✓ ✓✓), reacciones y pulsación larga
        decorateMessage(el, msg, isMine);
        appendScheduledTag(el, msg, isMine); // v3.4.20: "se enviará mañana..." con botón Cancelar

        // v3.4.15: deslizar hacia la derecha para responder (el mensaje sigue al dedo)
        attachSwipeToReply(el, msg);

        chatMessages.appendChild(el);
    });
    checkConfetti(messagesToShow);
    if (chatChanged || nearBottom) {
        setTimeout(() => { chatMessages.scrollTop = chatMessages.scrollHeight; }, 50);
    } else {
        chatMessages.scrollTop = prevTop;
    }
    applyChatSearchHighlight(false);
    refreshVoiceButtons();
}

sendBtn.addEventListener('click', () => sendMessage());
// v3.4.11: Enter envía; Mayús+Enter (o Ctrl+Enter) deja pasar el salto de línea nativo del textarea.
// e.isComposing evita enviar al confirmar una palabra con el teclado de predicción/IME.
messageInput.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' || e.isComposing) return;
    if (e.shiftKey) return;
    e.preventDefault();
    sendMessage();
});

// El campo crece con cada línea (máx. 6) y luego muestra scroll interno.
function autoSizeMessageInput() {
    messageInput.style.height = 'auto';
    const full = messageInput.scrollHeight;
    if (!full) { messageInput.style.height = ''; return; } // oculto (grabando/otra pantalla): no fijar 0px
    messageInput.style.height = Math.min(full, 120) + 'px';
    messageInput.style.overflowY = full > 120 ? 'auto' : 'hidden';
}

messageInput.addEventListener('input', () => {
    autoSizeMessageInput();
    if (messageInput.value.trim().length > 0) {
        sendBtn.style.display = 'flex';
        voiceBtn.style.display = 'none';
    } else {
        sendBtn.style.display = 'none';
        voiceBtn.style.display = 'flex';
    }
});

async function sendMessage(overrideText = null, type = 'text', audioOnly = false, extra = null) {
    const text = overrideText || messageInput.value.trim();
    if (!text || !activeChatUser || parentalLocked || isAccountBlocked) return;

    // Profanity Check (sólo para texto)
    if (type === 'text' && hasProfanity(text)) {
        applyStrike();
        return; // Stop message from being sent
    }

    // Note: Input is cleared only on successful send now to prevent data loss on error.

    // Si estamos editando un mensaje existente y es de tipo texto
    if (editingMessageId && type === 'text') {
        try {
            await db.collection("messages").doc(editingMessageId).update({
                text: text,
                isEdited: true
            });
            editingMessageId = null; // Reset
            replyingToMessage = null;
            // FIX: cancelReplyMode() solo vacía el input si editingMessageId sigue activo,
            // y aquí ya se había puesto a null, así que el texto editado se quedaba escrito.
            messageInput.value = '';
            messageInput.dispatchEvent(new Event('input'));
            const editBox = document.getElementById('reply-box-input');
            if (editBox) editBox.classList.remove('active');
        } catch (e) {
            console.error("Error al editar mensaje:", e);
            alert("No se pudo editar el mensaje. Inténtalo de nuevo.");
        }
        return;
    }

    const now = new Date();
    const time = `${now.getHours().toString().padStart(2, '0')}:${now.getMinutes().toString().padStart(2, '0')}`;
    
    // Preparar el mensaje nuevo
    const messageData = {
        senderId: auth.currentUser.uid,
        text: text,
        type: type,
        audioOnly: audioOnly,
        time: time,
        timestamp: firebase.firestore.FieldValue.serverTimestamp(),
        readBy: [auth.currentUser.uid] // Sender has already "read" it
    };
    if (extra) Object.assign(messageData, extra);

    // Agregar contexto de respuesta si existe
    if (replyingToMessage) {
        messageData.replyTo = replyingToMessage;
        cancelReplyMode(); // Reset visual state
    }

    if (activeChatUser.isGroup) {
        messageData.groupId = activeChatUser.uid;
    } else {
        messageData.receiverId = activeChatUser.uid;
    }

    try {
        console.log("Intentando enviar mensaje:", messageData);
        await db.collection("messages").add(messageData);
        console.log("Mensaje enviado con éxito");
        
        // Clear input only on success
        if (!overrideText) {
            messageInput.value = '';
            messageInput.dispatchEvent(new Event('input'));
        }
    } catch (e) {
        console.error("Error completo al enviar mensaje:", e);
        // Mostrar error detallado para facilitar el diagnóstico
        let errorMsg = "Error al enviar el mensaje.\n";
        if (e.code === 'permission-denied') {
            errorMsg += "❌ Sin permisos en Firestore. Comprueba que tu sesión sigue activa y que las reglas de seguridad permiten escribir mensajes.";
        } else if (e.code === 'unauthenticated') {
            errorMsg += "❌ No estás autenticado. Por favor, cierra sesión y vuelve a entrar.";
        } else if (e.code === 'unavailable') {
            errorMsg += "❌ Sin conexión a internet. Comprueba tu red e inténtalo de nuevo.";
        } else {
            errorMsg += "Código: " + (e.code || 'desconocido') + "\nDetalle: " + e.message;
        }
        alert(errorMsg);
    }
}

// Global click to close options menu
document.addEventListener('click', () => {
    document.querySelectorAll('.options-menu').forEach(m => m.classList.remove('active'));
});

// UI helpers para responder/editar/borrar
window.toggleMessageOptions = function(msgId, event) {
    event.stopPropagation();
    document.querySelectorAll('.options-menu').forEach(m => {
        if (m.id !== `options-${msgId}`) m.classList.remove('active');
    });
    const menu = document.getElementById(`options-${msgId}`);
    if (menu) menu.classList.toggle('active');
};

window.deleteMessage = async function(msgId) {
    if(!confirm("¿Deseas eliminar este mensaje para todos?")) return;
    try {
        await db.collection("messages").doc(msgId).update({
            isDeleted: true,
            text: ""
        });
    } catch(e) { console.error("Error eliminando mensaje:", e); }
};

window.startEditingMessage = function(msgId) {
    const msg = allMessages.find(m => m.id === msgId);
    if (!msg) return;

    editingMessageId = msgId;
    messageInput.value = msg.text;
    messageInput.dispatchEvent(new Event('input')); // muestra el botón de enviar
    messageInput.focus();
    // Reutilizamos la caja de reply visual para notificar que estamos editando
    const replyBox = document.getElementById('reply-box-input');
    document.getElementById('reply-sender-name').textContent = "Editando mensaje...";
    document.getElementById('reply-text-preview').textContent = msg.text;
    replyBox.classList.add('active');
};

function prepareReply(msgId, senderName, text) {
    editingMessageId = null; // Can't edit and reply at the same time
    replyingToMessage = { id: msgId, senderName, text };
    
    const replyBox = document.getElementById('reply-box-input');
    document.getElementById('reply-sender-name').textContent = `Responder a ${senderName}`;
    document.getElementById('reply-text-preview').textContent = text;
    replyBox.classList.add('active');
    messageInput.focus();
}

const btnCloseReply = document.getElementById('btn-close-reply');
if(btnCloseReply) {
    btnCloseReply.addEventListener('click', cancelReplyMode);
}

function cancelReplyMode() {
    replyingToMessage = null;
    if(editingMessageId) {
        editingMessageId = null;
        messageInput.value = '';
        messageInput.dispatchEvent(new Event('input'));
    }
    const replyBox = document.getElementById('reply-box-input');
    if (replyBox) replyBox.classList.remove('active');
}

// Voice recording logic has been migrated to the top of the file

// --- Unread / Read Logic ---

function markMessagesAsRead(entity) {
    if (!auth.currentUser || !entity || entity.isSelfNotes) return;
    const uid = auth.currentUser.uid;

    const unread = allMessages.filter(m => {
        if (readMessageIds.has(m.id)) return false;
        const isForMe = entity.isGroup
            ? (m.groupId === entity.uid && m.senderId !== uid)
            : (m.receiverId === uid && m.senderId === entity.uid);
        return isForMe;
    });

    if (unread.length === 0) return;

    // Marcar en el Set local INMEDIATAMENTE — nunca se borra aunque Firestore tarde
    unread.forEach(m => readMessageIds.add(m.id));
    renderContacts(); // Badge desaparece al instante

    // Persistir en Firestore en segundo plano
    const batch = db.batch();
    unread.forEach(m => {
        batch.update(db.collection("messages").doc(m.id), {
            readBy: firebase.firestore.FieldValue.arrayUnion(uid)
        });
    });
    batch.commit().catch(e => console.error("Error marking as read:", e));
}

function getUnreadCount(entity) {
    if (!auth.currentUser) return 0;
    const uid = auth.currentUser.uid;

    return allMessages.filter(m => {
        if (readMessageIds.has(m.id)) return false;
        if (m.senderId === uid) return false;
        const isForMe = entity.isGroup
            ? (m.groupId === entity.uid)
            : (m.receiverId === uid && m.senderId === entity.uid);
        // Considerar leídos los que ya tienen nuestro uid en readBy (de sesiones anteriores)
        const alreadyRead = m.readBy && m.readBy.includes(uid);
        return isForMe && !alreadyRead;
    }).length;
}

// --- Group Management Logic ---

btnNewGroup.addEventListener('click', () => {
    groupModal.classList.add('active');
    renderMemberSelection();
});

closeGroupModal.addEventListener('click', () => {
    groupModal.classList.remove('active');
    groupNameInput.value = '';
    if (memberSearchInput) { memberSearchInput.value = ''; }
});

if (memberSearchInput) {
  memberSearchInput.addEventListener('input', () => {
    renderMemberSelection(memberSearchInput.value.trim().toLowerCase());
  });
}

function renderMemberSelection(filter = '') {
    // Keep track of currently checked ones so we don't lose them on re-render
    const checkedUids = Array.from(memberSelectionList.querySelectorAll('input:checked'))
        .map(input => input.value);

    memberSelectionList.innerHTML = '';

    const filteredUsers = allUsers.filter(user => {
        if (user.uid === auth.currentUser.uid) return false;
        if (!filter) return true;
        return getDisplayName(user).toLowerCase().includes(filter) ||
               String(user.name || '').toLowerCase().includes(filter);
    });

    if (filteredUsers.length === 0) {
        memberSelectionList.innerHTML = '<div style="color: var(--text-secondary); padding: 10px; text-align: center;">No se encontraron contactos</div>';
        return;
    }

    filteredUsers.forEach(user => {
        const item = document.createElement('div');
        item.className = 'member-item';
        const isChecked = checkedUids.includes(user.uid) ? 'checked' : '';
        const safeName = escapeHtml(getDisplayName(user));
        item.innerHTML = `
            <input type="checkbox" id="check-${user.uid}" value="${user.uid}" ${isChecked}>
            <label for="check-${user.uid}">${safeName}</label>
        `;
        memberSelectionList.appendChild(item);
    });
}

btnCreateGroupSubmit.addEventListener('click', async () => {
    const name = groupNameInput.value.trim();
    if (!name) return alert("Por favor, ponle un nombre al grupo.");

    const selectedMembers = Array.from(memberSelectionList.querySelectorAll('input:checked'))
        .map(input => input.value);

    if (selectedMembers.length === 0) return alert("Selecciona al menos un miembro.");

    // Include self
    selectedMembers.push(auth.currentUser.uid);

    try {
        await db.collection("groups").add({
            name: name,
            members: selectedMembers,
            createdBy: auth.currentUser.uid,
            createdAt: firebase.firestore.FieldValue.serverTimestamp()
        });
        groupModal.classList.remove('active');
        groupNameInput.value = '';
        alert("¡Grupo creado con éxito!");
    } catch (e) {
        alert("Error creando grupo: " + e.message);
    }
});

// Mobile Back Button
btnBackSidebar.addEventListener('click', () => {
    appContainer.classList.remove('show-chat');
});

// --- Dial Pad Logic ---
btnOpenDialpad.addEventListener('click', () => {
    currentDialedNumber = "";
    dialpadNumberDisplay.textContent = "";
    dialpadError.textContent = "";
    dialpadModal.classList.add('active');
});

closeDialpadModal.addEventListener('click', () => {
    dialpadModal.classList.remove('active');
});

dialBtns.forEach(btn => {
    btn.addEventListener('click', () => {
        const val = btn.getAttribute('data-val');
        if (val) {
            if (currentDialedNumber.length < 4) {
                currentDialedNumber += val;
                dialpadNumberDisplay.textContent = currentDialedNumber;
                dialpadError.textContent = "";
            }
        }
    });
});

btnDialpadDelete.addEventListener('click', () => {
    currentDialedNumber = currentDialedNumber.slice(0, -1);
    dialpadNumberDisplay.textContent = currentDialedNumber;
    dialpadError.textContent = "";
});

btnDialpadCall.addEventListener('click', async () => {
    if (currentDialedNumber.length < 4) {
        dialpadError.textContent = "El número debe tener 4 dígitos";
        return;
    }

    try {
        // Solo permitir llamar a contactos aceptados
        const entity = allUsers.find(u => u.phoneNumber === currentDialedNumber);

        if (entity) {
            dialpadModal.classList.remove('active');
            startCall(false, false, entity); // Direct Call
        } else {
            dialpadError.textContent = "Usuario no encontrado";
        }
    } catch (e) {
        console.error("Dialpad search error:", e);
        dialpadError.textContent = "Error en la búsqueda";
    }
});

function openChatWith(entity) {
    if (!entity) return;
    activeChatUser = entity;
    const items = document.querySelectorAll('.contact-item');
    items.forEach(el => el.classList.remove('active'));

    activeContactName.textContent = entity.isGroup ? entity.name : getDisplayName(entity);
    const avatar = entity.isSelfNotes ? NOTES_AVATAR : entity.isGroup ?
        `https://ui-avatars.com/api/?name=${encodeURIComponent(entity.name)}&background=6366f1&color=fff` :
        getAvatarUrl(entity, 'random', 100);
    activeContactImg.src = avatar;

    chatHeaderInfo.classList.add('active');
    chatHeaderText.classList.add('active');
    welcomeMessage.style.display = 'none';
    chatInputArea.style.display = 'flex';
    const headerActions = document.getElementById('chat-header-actions');
    if (headerActions) headerActions.style.display = 'flex';
    // En "Notas para mí" no tiene sentido llamar (solo buscar)
    if (btnVideoCall) btnVideoCall.style.display = entity.isSelfNotes ? 'none' : '';
    if (btnVoiceCall) btnVoiceCall.style.display = entity.isSelfNotes ? 'none' : '';

    updateHeaderStatus();
    updatePollButton();
    renderMessages();
    markMessagesAsRead(entity);
    onChatActivated(entity);

    if (window.innerWidth <= 768) {
        appContainer.classList.add('show-chat');
    }
}

// --- Directory Logic ---
btnOpenDirectory.addEventListener('click', () => {
    directoryModal.classList.add('active');
    directorySearchInput.value = "";
    renderDirectory();
});

closeDirectoryModal.addEventListener('click', () => {
    directoryModal.classList.remove('active');
});

directorySearchInput.addEventListener('input', () => {
    renderDirectory(directorySearchInput.value.trim().toLowerCase());
});

function renderDirectory(filter = "") {
    directoryList.innerHTML = "";

    // Solo contactos aceptados (sin emails ni desconocidos)
    const displayList = allUsers.map(u => ({
        uid: u.uid,
        name: u.name,
        alias: u.alias,
        phoneNumber: u.phoneNumber,
        photoURL: u.photoURL,
        isRegistered: true
    }));

    // Filter and Sort
    const filtered = displayList.filter(u => {
        if (!filter) return true;
        return getDisplayName(u).toLowerCase().includes(filter) ||
               String(u.name || '').toLowerCase().includes(filter) ||
               (u.phoneNumber && u.phoneNumber.includes(filter));
    });

    if (filtered.length === 0) {
        directoryList.innerHTML = '<div style="text-align: center; color: var(--text-secondary); padding: 20px;">No se encontraron contactos</div>';
        return;
    }

    // Sort by display name
    filtered.sort((a, b) => getDisplayName(a).localeCompare(getDisplayName(b)));

    filtered.forEach(user => {
        const item = document.createElement('div');
        item.className = "directory-item";
        // V3 FIX: escape user data before inserting into innerHTML
        const safeName = escapeHtml(getDisplayName(user));
        const safePhone = escapeHtml(user.phoneNumber || '—');
        const avatar = getAvatarUrl(user, 'random', 100);

        item.innerHTML = `
            <div class="directory-item-info">
                <img src="${avatar}">
                <div class="directory-item-text">
                    <h4>${safeName}</h4>
                    <span>SEK: ${safePhone}</span>
                </div>
            </div>
            <div style="display: flex; gap: 8px;">
                <button class="btn-directory-action" data-action="chat" style="background: var(--primary); color: white;">
                    <i class="fas fa-comment"></i>
                </button>
                <button class="btn-directory-action" data-action="call" style="background: #25d366; color: white;">
                    <i class="fas fa-phone"></i>
                </button>
            </div>
        `;

        item.querySelector('[data-action="chat"]').addEventListener('click', () => {
            directoryModal.classList.remove('active');
            const fullUser = allUsers.find(u => u.uid === user.uid) || user;
            openChatWith(fullUser);
        });

        item.querySelector('[data-action="call"]').addEventListener('click', () => {
            directoryModal.classList.remove('active');
            const fullUser = allUsers.find(u => u.uid === user.uid) || user;
            startCall(false, false, fullUser);
        });

        directoryList.appendChild(item);
    });
}


// --- WhatsApp Features (v2.17) ---
const emojiBtn = document.getElementById('emoji-btn');
const attachBtn = document.getElementById('attach-btn');
const fileInput = document.getElementById('file-input');
let emojiPicker = null;

// Search contacts
const contactSearchInput = document.getElementById('contact-search-input');
if (contactSearchInput) {
    contactSearchInput.addEventListener('input', (e) => {
        renderContacts(e.target.value.toLowerCase());
    });
}
if (emojiBtn) {
    emojiBtn.addEventListener('click', () => {
        if (emojiPicker) { emojiPicker.remove(); emojiPicker = null; return; }
        emojiPicker = buildEmojiPanel();
        document.getElementById('chat-input-area').appendChild(emojiPicker);
    });
}

// Close emoji picker when clicking outside
document.addEventListener('click', (e) => {
    if (emojiPicker && !emojiPicker.contains(e.target) && e.target !== emojiBtn) {
        emojiPicker.remove();
        emojiPicker = null;
    }
});

// --- Attachment Logic ---
if (attachBtn) {
    attachBtn.addEventListener('click', () => fileInput.click());
}

if (fileInput) {
    fileInput.addEventListener('change', async (e) => {
        const file = e.target.files[0];
        if (!file) return;

        if (file.size > 5 * 1024 * 1024) {
            alert("El archivo es demasiado grande (máx 5MB)");
            return;
        }

        const fileName = `${Date.now()}_${file.name}`;
        const storageRef = storage.ref().child(`chat_files/${fileName}`);

        try {
            const snapshot = await storageRef.put(file);
            const url = await snapshot.ref.getDownloadURL();
            await sendMessage(url, file.type.startsWith('image/') ? 'image' : 'file');
        } catch (err) {
            console.error("Error subiendo archivo:", err);
            alert("Error al subir el archivo.");
        }
    });
}

// --- Alias Logic ---
const aliasModal = document.getElementById('alias-modal');
const aliasInput = document.getElementById('alias-input');
const btnSaveAlias = document.getElementById('btn-save-alias');
const btnEditAlias = document.getElementById('btn-edit-alias');
const closeAliasModal = document.getElementById('close-alias-modal');

btnEditAlias.addEventListener('click', () => {
    aliasInput.value = currentUserData.alias || '';
    fillBirthdayFields();
    aliasModal.classList.add('active');
    setTimeout(() => aliasInput.focus(), 100);
});

closeAliasModal.addEventListener('click', () => aliasModal.classList.remove('active'));

aliasModal.addEventListener('click', (e) => {
    if (e.target === aliasModal) aliasModal.classList.remove('active');
});

btnSaveAlias.addEventListener('click', async () => {
    const alias = aliasInput.value.trim();
    const birthday = readBirthdayFields();
    if (birthday === null) { alert('Para guardar tu cumpleaños elige el día y el mes (y que el día exista en ese mes).'); return; }
    try {
        await db.collection("users").doc(auth.currentUser.uid).update({ alias, birthday });
        currentUserData.alias = alias;
        currentUserData.birthday = birthday;
        showChatScreen(); // Actualiza el nombre en el sidebar
        aliasModal.classList.remove('active');
    } catch (e) {
        console.error("Error guardando alias:", e);
        alert("Error al guardar el alias. Inténtalo de nuevo.");
    }
});


// ═══════════════════════════════════════════════════════════════════════════
// NUEVAS FUNCIONES v3.4.9
// 1 Escritura · 2 Ticks · 3 Reacciones · 4 Foto de perfil
// 5 Editar (arreglos arriba) · 6 Buscar en chat · 7 Tema · 8 Sonidos
// ═══════════════════════════════════════════════════════════════════════════

// ─── 1. Indicador de escritura ─────────────────────────────────────────────
// Se guarda en el propio documento del usuario (typingTo / typingAt), que las reglas
// actuales ya permiten escribir. Máx. 1 escritura cada 3 s mientras tecleas.
let typingTimer = null;
let lastTypingWrite = 0;
let typingActiveFor = null;
let typingWasActive = false;
const TYPING_FRESH_MS = 6500;

function isUserTypingIn(u, ctxId) {
    return u.typingTo === ctxId && (Date.now() - (typingSeenAt[u.uid] || 0)) < TYPING_FRESH_MS;
}

function getTypingText(entity) {
    if (!entity || !auth.currentUser) return '';
    if (entity.isGroup) {
        const members = entity.members || [];
        const names = allUsers
            .filter(u => members.includes(u.uid) && isUserTypingIn(u, entity.uid))
            .map(u => getDisplayName(u));
        if (names.length === 0) return '';
        if (names.length === 1) return `${names[0]} está escribiendo`;
        if (names.length === 2) return `${names[0]} y ${names[1]} están escribiendo`;
        return 'Varios están escribiendo';
    }
    const u = allUsers.find(x => x.uid === entity.uid);
    return (u && isUserTypingIn(u, auth.currentUser.uid)) ? 'escribiendo' : '';
}

function notifyTyping() {
    if (!auth.currentUser || !activeChatUser || editingMessageId || draftRestoring || activeChatUser.isSelfNotes) return;
    if (messageInput.value.trim() === '') { stopTyping(); return; }
    const now = Date.now();
    if (typingActiveFor !== activeChatUser.uid || now - lastTypingWrite > 3000) {
        lastTypingWrite = now;
        typingActiveFor = activeChatUser.uid;
        db.collection("users").doc(auth.currentUser.uid)
            .update({ typingTo: activeChatUser.uid, typingAt: now })
            .catch(() => { });
    }
    clearTimeout(typingTimer);
    typingTimer = setTimeout(stopTyping, 4000);
}

function stopTyping() {
    clearTimeout(typingTimer);
    if (!typingActiveFor) return;
    typingActiveFor = null;
    lastTypingWrite = 0;
    if (auth.currentUser) {
        db.collection("users").doc(auth.currentUser.uid)
            .update({ typingTo: null, typingAt: null })
            .catch(() => { });
    }
}

messageInput.addEventListener('input', notifyTyping);
messageInput.addEventListener('blur', stopTyping);
messageInput.addEventListener('keydown', (e) => {
    // Esc cancela una edición o una respuesta en curso
    if (e.key === 'Escape' && (editingMessageId || replyingToMessage)) cancelReplyMode();
});

// Caducidad si el otro cierra la pestaña a medias: refresca cuando deja de estar vigente.
setInterval(() => {
    if (!auth.currentUser) return;
    const active = allUsers.some(u => u.typingTo && (Date.now() - (typingSeenAt[u.uid] || 0)) < TYPING_FRESH_MS);
    if (typingWasActive && !active) {
        updateHeaderStatus();
        const f = document.getElementById('contact-search-input');
        renderContacts(f ? f.value.toLowerCase() : '');
    }
    typingWasActive = active;
}, 2000);


// ─── 2. Confirmaciones de lectura (✓ enviado, ✓✓ recibido, ✓✓ azul leído) ──
// "Recibido" = el dispositivo del destinatario ya tiene el mensaje (deliveredTo).
// "Leído" reutiliza readBy, que la app ya actualizaba al abrir el chat.
const deliveredPending = new Set();

function markDelivered() {
    if (!auth.currentUser) return;
    const uid = auth.currentUser.uid;
    const myGroupIds = new Set(allGroups.map(g => g.uid));
    const toMark = allMessages.filter(m =>
        m.senderId !== uid &&
        m.type !== 'call' &&
        !deliveredPending.has(m.id) &&
        !(m.deliveredTo && m.deliveredTo.includes(uid)) &&
        ((!m.groupId && m.receiverId === uid) || (m.groupId && myGroupIds.has(m.groupId)))
    );
    if (toMark.length === 0) return;

    // Firestore admite 500 operaciones por lote
    for (let i = 0; i < toMark.length; i += 400) {
        const batch = db.batch();
        toMark.slice(i, i + 400).forEach(m => {
            deliveredPending.add(m.id); // no se reintenta en esta sesión aunque falle
            batch.update(db.collection("messages").doc(m.id), {
                deliveredTo: firebase.firestore.FieldValue.arrayUnion(uid)
            });
        });
        batch.commit().catch(e => console.warn("No se pudo marcar como recibido:", e.code || e.message));
    }
}

function getTicksHtml(msg) {
    if (!msg.timestamp || typeof msg.timestamp.toMillis !== 'function') {
        return `<span class="msg-ticks" title="Enviando"><i class="far fa-clock" style="font-size:10px;letter-spacing:0;"></i></span>`;
    }
    const sender = msg.senderId;
    if (!msg.groupId && msg.receiverId === sender) return `<span class="msg-ticks" title="Guardado">✓</span>`;
    let recipients;
    if (msg.groupId) {
        const g = allGroups.find(x => x.uid === msg.groupId);
        recipients = g ? (g.members || []).filter(id => id !== sender) : [];
    } else {
        recipients = msg.receiverId ? [msg.receiverId] : [];
    }
    const readBy = msg.readBy || [];
    const deliveredTo = msg.deliveredTo || [];
    if (recipients.length === 0) return `<span class="msg-ticks" title="Enviado">✓</span>`;

    if (recipients.every(r => readBy.includes(r))) {
        return `<span class="msg-ticks read" title="Leído">✓✓</span>`;
    }
    if (recipients.every(r => deliveredTo.includes(r) || readBy.includes(r))) {
        return `<span class="msg-ticks" title="Recibido">✓✓</span>`;
    }
    return `<span class="msg-ticks" title="Enviado">✓</span>`;
}


// ─── 3. Reacciones a mensajes ──────────────────────────────────────────────
const REACTION_EMOJIS = ['❤️', '😂', '👍', '😮', '😢', '🙏'];
let reactionPickerOpenedAt = 0;

function decorateMessage(el, msg, isMine) {
    if (msg.type === 'call') return;

    // Ticks dentro de la hora del mensaje
    if (isMine) {
        const t = el.querySelector('.time');
        if (t) t.insertAdjacentHTML('beforeend', getTicksHtml(msg));
    }

    // Reacciones existentes (se pintan con DOM/textContent y solo emojis de la lista)
    const myUid = auth.currentUser.uid;
    const counts = {};
    Object.values(msg.reactions || {}).forEach(e => {
        if (REACTION_EMOJIS.includes(e)) counts[e] = (counts[e] || 0) + 1;
    });
    const mineEmoji = msg.reactions && msg.reactions[myUid];
    // v3.4.15: reacciones NUEVAS (respecto a la última vez que se pintó este mensaje) se animan
    const prevReacts = reactionSnapshot.get(msg.id);
    const freshEmojis = new Set();
    if (prevReacts) {
        Object.entries(msg.reactions || {}).forEach(([uid, em]) => {
            if (prevReacts[uid] !== em && REACTION_EMOJIS.includes(em)) freshEmojis.add(em);
        });
    }
    reactionSnapshot.set(msg.id, Object.assign({}, msg.reactions || {}));
    const keys = Object.keys(counts);
    if (keys.length > 0) {
        el.classList.add('has-reactions');
        const bar = document.createElement('div');
        bar.className = 'message-reactions';
        keys.forEach(emoji => {
            const chip = document.createElement('span');
            if (emoji === mineEmoji) chip.className = 'mine';
            if (freshEmojis.has(emoji)) chip.classList.add('react-pop');
            chip.textContent = emoji;
            if (counts[emoji] > 1) {
                const c = document.createElement('span');
                c.className = 'reaction-count';
                c.textContent = ' ' + counts[emoji];
                chip.appendChild(c);
            }
            bar.appendChild(chip);
        });
        el.appendChild(bar);
        if (freshEmojis.size) spawnReactionBurst(el, Array.from(freshEmojis)[0]);
    }

    // Pulsación larga (móvil) o clic derecho (escritorio)
    let lpTimer = null, sx = 0, sy = 0;
    el.addEventListener('touchstart', (e) => {
        sx = e.touches[0].clientX; sy = e.touches[0].clientY;
        clearTimeout(lpTimer);
        lpTimer = setTimeout(() => { lpTimer = null; showReactionPicker(el, msg); }, 500);
    }, { passive: true });
    el.addEventListener('touchmove', (e) => {
        if (!lpTimer) return;
        const t = e.touches[0];
        if (Math.abs(t.clientX - sx) > 10 || Math.abs(t.clientY - sy) > 10) { clearTimeout(lpTimer); lpTimer = null; }
    }, { passive: true });
    ['touchend', 'touchcancel'].forEach(ev => el.addEventListener(ev, () => {
        if (lpTimer) { clearTimeout(lpTimer); lpTimer = null; }
    }, { passive: true }));
    el.addEventListener('contextmenu', (e) => {
        // No se bloquea el menú nativo si hay texto seleccionado (para poder copiar)
        if (window.getSelection && String(window.getSelection()).length > 0) return;
        e.preventDefault();
        showReactionPicker(el, msg);
    });
}

function closeReactionPickers() {
    document.querySelectorAll('.reaction-picker').forEach(p => p.remove());
}

function showReactionPicker(el, msg) {
    closeReactionPickers();
    const myEmoji = msg.reactions && msg.reactions[auth.currentUser.uid];
    const picker = document.createElement('div');
    picker.className = 'reaction-picker';
    REACTION_EMOJIS.forEach(emoji => {
        const s = document.createElement('span');
        s.textContent = emoji;
        if (emoji === myEmoji) s.classList.add('selected');
        s.addEventListener('click', (e) => {
            e.stopPropagation();
            closeReactionPickers();
            toggleReaction(msg.id, emoji);
        });
        picker.appendChild(s);
    });
    // v3.4.15: acciones extra (responder y, en grupos, fijar)
    if (!msg.isDeleted) {
        const rp = document.createElement('span');
        rp.className = 'picker-action'; rp.textContent = '↩️'; rp.title = 'Responder';
        rp.addEventListener('click', (e) => { e.stopPropagation(); closeReactionPickers(); startReplyTo(msg); });
        picker.appendChild(rp);
        if (msg.type === 'text' && !msg.sticker) {
            const sp = document.createElement('span');
            sp.className = 'picker-action'; sp.textContent = isStarredMsg(msg.id) ? '🌟' : '⭐'; sp.title = isStarredMsg(msg.id) ? 'Quitar de destacados' : 'Destacar';
            sp.addEventListener('click', (e) => { e.stopPropagation(); closeReactionPickers(); toggleStar(msg); });
            picker.appendChild(sp);
        }
        if (msg.type === 'text') {
            const fp = document.createElement('span');
            fp.className = 'picker-action'; fp.textContent = '➡️'; fp.title = 'Reenviar';
            fp.addEventListener('click', (e) => { e.stopPropagation(); closeReactionPickers(); openForwardModal(msg); });
            picker.appendChild(fp);
        }
        if (activeChatUser && activeChatUser.isGroup && canPinInActiveGroup() && msg.type === 'text' && !msg.sticker) {
            const pp = document.createElement('span');
            pp.className = 'picker-action'; pp.textContent = '📌'; pp.title = 'Fijar mensaje';
            pp.addEventListener('click', (e) => { e.stopPropagation(); closeReactionPickers(); pinGroupMessage(msg); });
            picker.appendChild(pp);
        }
    }
    reactionPickerOpenedAt = Date.now();
    el.appendChild(picker);
}

document.addEventListener('click', (e) => {
    if (Date.now() - reactionPickerOpenedAt < 400) return; // ignora el "clic" que sigue a la pulsación larga
    if (!e.target.closest('.reaction-picker')) closeReactionPickers();
});

async function toggleReaction(msgId, emoji) {
    if (!auth.currentUser) return;
    const uid = auth.currentUser.uid;
    const msg = allMessages.find(m => m.id === msgId);
    if (!msg || msg.isDeleted) return;
    const current = msg.reactions && msg.reactions[uid];
    try {
        await db.collection("messages").doc(msgId).update({
            [`reactions.${uid}`]: current === emoji
                ? firebase.firestore.FieldValue.delete()   // mismo emoji otra vez = quitar
                : emoji
        });
    } catch (e) {
        console.error("Error al reaccionar:", e);
    }
}


// ─── 4. Foto de perfil personalizada (guardada en el propio perfil, sin Storage) ──
const avatarPreview = document.getElementById('avatar-preview');
const btnChangeAvatar = document.getElementById('btn-change-avatar');
const btnRemoveAvatar = document.getElementById('btn-remove-avatar');
const avatarFileInput = document.getElementById('avatar-file-input');

// Recorta cuadrado y reduce la foto a unos pocos KB para que quepa en Firestore
function resizeImageToDataUrl(file, size = 128) {
    return new Promise((resolve, reject) => {
        const url = URL.createObjectURL(file);
        const img = new Image();
        img.onload = () => {
            URL.revokeObjectURL(url);
            const render = (px, quality) => {
                const c = document.createElement('canvas');
                c.width = c.height = px;
                const side = Math.min(img.width, img.height);
                c.getContext('2d').drawImage(img, (img.width - side) / 2, (img.height - side) / 2, side, side, 0, 0, px, px);
                return c.toDataURL('image/jpeg', quality);
            };
            let out = render(size, 0.8);
            if (out.length > 40000) out = render(96, 0.6);
            resolve(out);
        };
        img.onerror = () => { URL.revokeObjectURL(url); reject(new Error('Imagen no válida')); };
        img.src = url;
    });
}

function setAvatarBusy(busy) {
    if (btnChangeAvatar) btnChangeAvatar.disabled = busy;
    if (btnRemoveAvatar) btnRemoveAvatar.disabled = busy;
}

if (btnEditAlias && avatarPreview) {
    btnEditAlias.addEventListener('click', () => {
        avatarPreview.src = getAvatarUrl(currentUserData, '00a884', 200);
    });
}

if (btnChangeAvatar && avatarFileInput) {
    btnChangeAvatar.addEventListener('click', () => avatarFileInput.click());

    avatarFileInput.addEventListener('change', async (e) => {
        const file = e.target.files[0];
        avatarFileInput.value = '';
        if (!file) return;
        if (!file.type.startsWith('image/')) { alert("Elige un archivo de imagen."); return; }

        setAvatarBusy(true);
        try {
            const dataUrl = await resizeImageToDataUrl(file, 128);
            if (!AVATAR_DATA_RE.test(dataUrl) || dataUrl.length > 45000) throw new Error('Foto demasiado grande');
            await db.collection("users").doc(auth.currentUser.uid).update({ photoURL: dataUrl });
            currentUserData.photoURL = dataUrl;
            avatarPreview.src = dataUrl;
            showChatScreen();
        } catch (err) {
            console.error("Error guardando foto de perfil:", err);
            alert("No se pudo guardar la foto. Prueba con otra imagen.");
        } finally {
            setAvatarBusy(false);
        }
    });
}

if (btnRemoveAvatar) {
    btnRemoveAvatar.addEventListener('click', async () => {
        if (!currentUserData || !currentUserData.photoURL) return;
        setAvatarBusy(true);
        try {
            await db.collection("users").doc(auth.currentUser.uid).update({
                photoURL: firebase.firestore.FieldValue.delete()
            });
            delete currentUserData.photoURL;
            avatarPreview.src = getAvatarUrl(currentUserData, '00a884', 200);
            showChatScreen();
        } catch (err) {
            console.error("Error quitando foto:", err);
            alert("No se pudo quitar la foto.");
        } finally {
            setAvatarBusy(false);
        }
    });
}


// ─── 6. Buscar dentro de un chat ───────────────────────────────────────────
const chatSearchBar = document.getElementById('chat-search-bar');
const chatSearchInput = document.getElementById('chat-search-input');
const chatSearchCount = document.getElementById('chat-search-count');
const btnChatSearch = document.getElementById('btn-chat-search');
let chatSearchMatches = [];   // ids de mensaje que coinciden, en orden cronológico
let chatSearchIndex = -1;
let chatSearchChatUid = null;

// Sin distinguir mayúsculas ni tildes ("cancion" encuentra "canción")
function normalizeSearchText(s) {
    return String(s || '').toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '');
}

function openChatSearch() {
    if (!activeChatUser) return;
    chatSearchChatUid = activeChatUser.uid;
    chatSearchBar.classList.add('active');
    chatSearchInput.focus();
    chatSearchInput.select();
}

function closeChatSearch() {
    chatSearchBar.classList.remove('active');
    chatSearchInput.value = '';
    chatSearchCount.textContent = '';
    chatSearchMatches = [];
    chatSearchIndex = -1;
    chatSearchChatUid = null;
    chatMessages.querySelectorAll('.search-match, .search-match-current')
        .forEach(m => m.classList.remove('search-match', 'search-match-current'));
}

function applyChatSearchHighlight(scrollToCurrent = false) {
    if (!chatSearchBar || !chatSearchBar.classList.contains('active')) return;
    if (!activeChatUser || activeChatUser.uid !== chatSearchChatUid) { closeChatSearch(); return; }

    chatMessages.querySelectorAll('.search-match, .search-match-current')
        .forEach(m => m.classList.remove('search-match', 'search-match-current'));

    const q = normalizeSearchText(chatSearchInput.value.trim());
    if (!q) { chatSearchMatches = []; chatSearchIndex = -1; chatSearchCount.textContent = ''; return; }

    const visibleIds = Array.from(chatMessages.querySelectorAll('.message')).map(el => el.dataset.id);
    chatSearchMatches = visibleIds.filter(id => {
        const m = allMessages.find(x => x.id === id);
        return m && m.type === 'text' && !m.isDeleted && normalizeSearchText(m.text).includes(q);
    });

    if (chatSearchMatches.length === 0) { chatSearchIndex = -1; chatSearchCount.textContent = '0'; return; }
    if (chatSearchIndex < 0 || chatSearchIndex >= chatSearchMatches.length) {
        chatSearchIndex = chatSearchMatches.length - 1; // empieza por el más reciente
    }

    chatSearchMatches.forEach((id, i) => {
        const el = chatMessages.querySelector(`.message[data-id="${id}"]`);
        if (el) el.classList.add(i === chatSearchIndex ? 'search-match-current' : 'search-match');
    });
    chatSearchCount.textContent = `${chatSearchIndex + 1}/${chatSearchMatches.length}`;

    if (scrollToCurrent) {
        const cur = chatMessages.querySelector(`.message[data-id="${chatSearchMatches[chatSearchIndex]}"]`);
        if (cur) cur.scrollIntoView({ block: 'center', behavior: 'smooth' });
    }
}

function stepChatSearch(dir) {
    if (chatSearchMatches.length === 0) return;
    chatSearchIndex = (chatSearchIndex + dir + chatSearchMatches.length) % chatSearchMatches.length;
    applyChatSearchHighlight(true);
}

if (btnChatSearch && chatSearchBar) {
    btnChatSearch.addEventListener('click', () => {
        if (chatSearchBar.classList.contains('active')) closeChatSearch(); else openChatSearch();
    });
    chatSearchInput.addEventListener('input', () => { chatSearchIndex = -1; applyChatSearchHighlight(true); });
    chatSearchInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') { e.preventDefault(); stepChatSearch(e.shiftKey ? 1 : -1); }
        else if (e.key === 'Escape') closeChatSearch();
    });
    document.getElementById('chat-search-prev').addEventListener('click', () => stepChatSearch(-1));
    document.getElementById('chat-search-next').addEventListener('click', () => stepChatSearch(1));
    document.getElementById('chat-search-close').addEventListener('click', closeChatSearch);
}


// ─── 7. Modo oscuro / claro ────────────────────────────────────────────────
const btnThemeToggle = document.getElementById('btn-theme-toggle');

function applyTheme(theme, persist = true) {
    if (theme === 'dark') document.documentElement.setAttribute('data-theme', 'dark');
    else document.documentElement.removeAttribute('data-theme');
    if (btnThemeToggle) {
        btnThemeToggle.classList.toggle('fa-sun', theme === 'dark');
        btnThemeToggle.classList.toggle('fa-moon', theme !== 'dark');
    }
    if (persist) { try { localStorage.setItem('chatsek-theme', theme); } catch (e) { } }
}

applyTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light', false);
if (btnThemeToggle) {
    btnThemeToggle.addEventListener('click', () => {
        applyTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark');
    });
}


// ─── 8. Sonidos de notificación ────────────────────────────────────────────
// Los sonidos se sintetizan con Web Audio: sin archivos externos, sin CSP extra.
const SOUND_PREFS_KEY = 'chatsek-sound';
let soundPrefs = { sound: 'ding', volume: 0.6 };
try {
    const saved = JSON.parse(localStorage.getItem(SOUND_PREFS_KEY) || 'null');
    if (saved && typeof saved === 'object') {
        if (['ding', 'pop', 'bell', 'chime', 'off'].includes(saved.sound)) soundPrefs.sound = saved.sound;
        if (typeof saved.volume === 'number' && saved.volume >= 0 && saved.volume <= 1) soundPrefs.volume = saved.volume;
    }
} catch (e) { }

const SOUND_DEFS = {
    ding:  [{ f: 880, t: 0, d: 0.22 }, { f: 1320, t: 0.09, d: 0.32 }],
    pop:   [{ f: 620, t: 0, d: 0.09, type: 'triangle' }, { f: 420, t: 0.05, d: 0.09, type: 'triangle' }],
    bell:  [{ f: 659, t: 0, d: 0.9 }, { f: 1318, t: 0, d: 0.6 }, { f: 1976, t: 0, d: 0.35 }],
    chime: [{ f: 784, t: 0, d: 0.22 }, { f: 988, t: 0.14, d: 0.22 }, { f: 1175, t: 0.28, d: 0.4 }]
};

let notifAudioCtx = null;
let lastSoundAt = 0;

function getNotifAudioCtx() {
    if (!notifAudioCtx) {
        const AC = window.AudioContext || window.webkitAudioContext;
        if (!AC) return null;
        notifAudioCtx = new AC();
    }
    if (notifAudioCtx.state === 'suspended') notifAudioCtx.resume().catch(() => { });
    return notifAudioCtx;
}

// Los navegadores solo dejan sonar audio tras un gesto del usuario: se "desbloquea" en el primero.
['click', 'touchstart', 'keydown'].forEach(ev =>
    document.addEventListener(ev, () => getNotifAudioCtx(), { once: true, passive: true }));

function playTone(ctx, { f, t, d, type = 'sine' }, vol) {
    const start = ctx.currentTime + t;
    const o = ctx.createOscillator();
    const g = ctx.createGain();
    o.type = type;
    o.frequency.setValueAtTime(f, start);
    g.gain.setValueAtTime(0.0001, start);
    g.gain.exponentialRampToValueAtTime(Math.max(0.0002, vol * 0.4), start + 0.012);
    g.gain.exponentialRampToValueAtTime(0.0001, start + d);
    o.connect(g);
    g.connect(ctx.destination);
    o.start(start);
    o.stop(start + d + 0.05);
}

function playNotificationSound(force = false) {
    if (soundPrefs.sound === 'off' || soundPrefs.volume <= 0) return;
    const now = Date.now();
    if (!force && now - lastSoundAt < 800) return; // evita ráfagas
    lastSoundAt = now;
    const ctx = getNotifAudioCtx();
    const def = SOUND_DEFS[soundPrefs.sound];
    if (!ctx || !def) return;
    def.forEach(tone => playTone(ctx, tone, soundPrefs.volume));
}

function saveSoundPrefs() {
    try { localStorage.setItem(SOUND_PREFS_KEY, JSON.stringify(soundPrefs)); } catch (e) { }
}

(function initSoundSettings() {
    const btn = document.getElementById('btn-sound-settings');
    const menu = document.getElementById('sound-settings-menu');
    const vol = document.getElementById('notif-volume');
    const testBtn = document.getElementById('btn-test-sound');
    if (!btn || !menu) return;

    const radios = menu.querySelectorAll('input[name="notif-sound"]');
    radios.forEach(r => { r.checked = (r.value === soundPrefs.sound); });
    if (vol) vol.value = Math.round(soundPrefs.volume * 100);
    btn.classList.toggle('fa-bell-slash', soundPrefs.sound === 'off');
    btn.classList.toggle('fa-bell', soundPrefs.sound !== 'off');

    btn.addEventListener('click', (e) => { e.stopPropagation(); menu.classList.toggle('active'); });
    document.addEventListener('click', (e) => {
        if (!menu.contains(e.target) && e.target !== btn) menu.classList.remove('active');
    });

    radios.forEach(r => r.addEventListener('change', () => {
        soundPrefs.sound = r.value;
        saveSoundPrefs();
        btn.classList.toggle('fa-bell-slash', soundPrefs.sound === 'off');
        btn.classList.toggle('fa-bell', soundPrefs.sound !== 'off');
        playNotificationSound(true); // vista previa al elegir
    }));
    if (vol) {
        vol.addEventListener('input', () => { soundPrefs.volume = Number(vol.value) / 100; saveSoundPrefs(); });
        vol.addEventListener('change', () => playNotificationSound(true));
    }
    if (testBtn) testBtn.addEventListener('click', () => playNotificationSound(true));
})();


// ─── Notas de voz en Firestore (sin Storage) ───────────────────────────────
// Cada audio se guarda en su propio documento de la colección "audios". El mensaje
// solo lleva el id, así que el historial del chat no descarga audios hasta que se pulsa "Escuchar".
async function sendAudioNote(blob) {
    if (!activeChatUser || !auth.currentUser) return;
    const target = activeChatUser;

    let dataUrl;
    try {
        dataUrl = await new Promise((resolve, reject) => {
            const fr = new FileReader();
            fr.onload = () => resolve(fr.result);
            fr.onerror = () => reject(fr.error || new Error('lectura'));
            fr.readAsDataURL(blob);
        });
    } catch (e) {
        console.error("Error leyendo audio:", e);
        alert("No se pudo preparar la nota de voz.");
        return;
    }

    if (typeof dataUrl !== 'string' || !dataUrl.startsWith('data:audio/') || dataUrl.length > 700000) {
        alert("⚠️ Audio demasiado largo. Máximo 30 segundos.");
        return;
    }
    if (!activeChatUser || activeChatUser.uid !== target.uid) {
        alert("Cambiaste de chat mientras se preparaba el audio. Vuelve a grabarlo.");
        return;
    }

    const audioDoc = {
        senderId: auth.currentUser.uid,
        data: dataUrl,
        createdAt: firebase.firestore.FieldValue.serverTimestamp()
    };
    if (target.isGroup) audioDoc.groupId = target.uid; else audioDoc.receiverId = target.uid;

    try {
        const ref = await db.collection("audios").add(audioDoc);
        await sendMessage('🎤 Nota de voz', 'audio', false, { audioId: ref.id });
    } catch (e) {
        console.error("Error enviando nota de voz:", e);
        alert("No se pudo enviar la nota de voz." + (e.code === 'permission-denied' ? "\n(Faltan las reglas nuevas de Firestore para 'audios'.)" : ""));
    }
}

// Un único reproductor fuera del DOM: la reproducción no se corta cuando el chat se repinta
const voicePlayer = new Audio();
let currentPlayingAudioId = null;
const audioCache = new Map();

function refreshVoiceButtons() {
    document.querySelectorAll('.voice-play-btn').forEach(b => {
        const playing = b.dataset.audioId === currentPlayingAudioId && !voicePlayer.paused && !voicePlayer.ended;
        b.classList.toggle('playing', playing);
        b.innerHTML = playing ? '<i class="fas fa-pause"></i> Pausar' : '<i class="fas fa-play"></i> Escuchar nota de voz';
    });
}
['play', 'pause', 'ended'].forEach(evName => voicePlayer.addEventListener(evName, refreshVoiceButtons));

async function loadAndPlayAudio(audioId, btn) {
    if (currentPlayingAudioId === audioId && !voicePlayer.paused) { voicePlayer.pause(); return; }
    try {
        let data = audioCache.get(audioId);
        if (!data) {
            btn.disabled = true;
            btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Cargando...';
            const snap = await db.collection("audios").doc(audioId).get();
            data = snap.exists ? snap.data().data : null;
            if (typeof data !== 'string' || !data.startsWith('data:audio/')) throw new Error('Audio no válido');
            audioCache.set(audioId, data);
            if (audioCache.size > 10) audioCache.delete(audioCache.keys().next().value);
        }
        if (currentPlayingAudioId !== audioId) voicePlayer.src = data;
        currentPlayingAudioId = audioId;
        await voicePlayer.play();
    } catch (e) {
        console.error("Error reproduciendo audio:", e);
        alert("No se pudo reproducir la nota de voz.");
    } finally {
        btn.disabled = false;
        refreshVoiceButtons();
    }
}

// Los adjuntos (imágenes/archivos) necesitaban Storage: se oculta el clip
if (attachBtn) attachBtn.style.display = 'none';



// ═══════════════════════════════════════════════════════════════════════════
// v3.4.11 · Ojo de contraseña · Atajo de administrador
// ═══════════════════════════════════════════════════════════════════════════

// ─── Ojo para ver la contraseña en el login ────────────────────────────────
function setPasswordVisible(visible) {
    const input = document.getElementById('password');
    const btn = document.getElementById('toggle-password');
    if (!input || !btn) return;
    input.type = visible ? 'text' : 'password';
    const open = btn.querySelector('.eye-open');
    const closed = btn.querySelector('.eye-closed');
    if (open) open.hidden = visible;
    if (closed) closed.hidden = !visible;
    const label = visible ? 'Ocultar contraseña' : 'Mostrar contraseña';
    btn.setAttribute('aria-label', label);
    btn.title = label;
}

(function initPasswordToggle() {
    const input = document.getElementById('password');
    const btn = document.getElementById('toggle-password');
    if (!input || !btn) return;
    // mousedown+preventDefault: pulsar el ojo no le quita el foco al campo
    btn.addEventListener('mousedown', (e) => e.preventDefault());
    btn.addEventListener('click', () => {
        const willShow = input.type === 'password';
        const pos = input.selectionStart;
        setPasswordVisible(willShow);
        input.focus();
        try { input.setSelectionRange(pos, pos); } catch (e) { /* algunos navegadores no lo permiten */ }
    });
})();

// ─── Atajo Ctrl+Mayús+H: abrir/cerrar el panel de administración ───────────
// Solo funciona dentro del chat y solo para admin / super_admin.
// En Mac se usa Cmd+Mayús+H.
document.addEventListener('keydown', (e) => {
    if (!(e.ctrlKey || e.metaKey) || !e.shiftKey || e.altKey) return;
    if (e.code !== 'KeyH' && String(e.key).toLowerCase() !== 'h') return;
    if (!currentUserData || !(currentUserData.role === 'admin' || currentUserData.role === 'super_admin')) return;
    if (!chatScreen.classList.contains('active')) return;
    e.preventDefault();
    if (adminModal.classList.contains('active')) adminModal.classList.remove('active');
    else btnAdminPanel.click();
});


// ═══════════════ v3.4.15: nuevas funciones ═══════════════

// ─── Panel de emojis y stickers ───
const EMOJI_SETS = {
    '😀': ['😀','😃','😄','😁','😆','😅','😂','🤣','😊','🙂','😉','😍','🥰','😘','😋','😜','🤪','😎','🤩','🥳','😏','😴','🤔','🤗','😬','😱','😭','😢','😡','🥺','😇','🤭'],
    '👍': ['👍','👎','👏','🙌','🙏','💪','👋','🤝','✌️','🤞','👌','🤙','☝️','👀','🧠','❤️','💙','💚','💛','💜','🧡','💔','✨','🔥','⭐','💯','🎉','🎈','🎁'],
    '🐶': ['🐶','🐱','🐭','🐹','🐰','🦊','🐻','🐼','🐨','🐯','🦁','🐮','🐷','🐸','🐵','🐔','🐧','🐦','🦆','🦉','🦄','🐝','🦋','🐢','🐙','🐬','🐳','🦖'],
    '⚽': ['⚽','🏀','🏈','⚾','🎾','🏐','🏓','🎮','🎲','🎯','🎨','🎸','🎧','🚲','🛹','🏆','🥇','🍕','🍔','🍟','🌭','🍦','🍩','🍪','🍎','🍌','🍓','🥤']
};
const STICKERS = ['🦄','🐶','🐱','🐼','🦊','🐸','🐵','🦁','🐯','🐧','🦖','🐙','⚽','🏀','🎮','🚀','🌈','🍕','🍦','🎂','🎉','🏆','💙','⭐'];

function isEmojiOnly(t) {
    if (typeof t !== 'string' || !t || t.length > 24) return false;
    try {
        if (!/^(?:\p{Extended_Pictographic}|\u200d|\ufe0f|\s)+$/u.test(t)) return false;
        return (t.match(/\p{Extended_Pictographic}/gu) || []).length <= 3;
    } catch (e) { return false; }
}

function insertEmojiInInput(emoji) {
    const v = messageInput.value;
    const st = typeof messageInput.selectionStart === 'number' ? messageInput.selectionStart : v.length;
    const en = typeof messageInput.selectionEnd === 'number' ? messageInput.selectionEnd : st;
    messageInput.value = v.slice(0, st) + emoji + v.slice(en);
    try { messageInput.setSelectionRange(st + emoji.length, st + emoji.length); } catch (e) { /* no crítico */ }
    messageInput.focus();
    messageInput.dispatchEvent(new Event('input'));
}

async function sendSticker(emoji) {
    if (!activeChatUser || editingMessageId || !STICKERS.includes(emoji)) return;
    await sendMessage(emoji, 'text', false, { sticker: true });
}

function buildEmojiPanel() {
    const panel = document.createElement('div');
    panel.className = 'emoji-picker emoji-panel';
    const tabs = document.createElement('div');
    tabs.className = 'emoji-tabs';
    const grid = document.createElement('div');
    grid.className = 'emoji-grid';
    const tabKeys = Object.keys(EMOJI_SETS).concat(['🎭']);
    function show(key) {
        Array.from(tabs.children).forEach(b => b.classList.toggle('active', b.dataset.tab === key));
        grid.innerHTML = '';
        grid.classList.toggle('stickers', key === '🎭');
        const list = key === '🎭' ? STICKERS : EMOJI_SETS[key];
        list.forEach(emoji => {
            const span = document.createElement('span');
            span.className = key === '🎭' ? 'sticker-item' : 'emoji-item';
            span.textContent = emoji;
            span.addEventListener('click', () => {
                if (key === '🎭') {
                    sendSticker(emoji);
                    if (emojiPicker) { emojiPicker.remove(); emojiPicker = null; }
                } else {
                    insertEmojiInInput(emoji);
                }
            });
            grid.appendChild(span);
        });
    }
    tabKeys.forEach(k => {
        const b = document.createElement('button');
        b.type = 'button'; b.dataset.tab = k; b.textContent = k;
        b.title = k === '🎭' ? 'Stickers' : 'Emojis';
        b.addEventListener('click', () => show(k));
        tabs.appendChild(b);
    });
    panel.appendChild(tabs); panel.appendChild(grid);
    show(tabKeys[0]);
    return panel;
}

// ─── Animación de reacciones ───
const reactionSnapshot = new Map();
function spawnReactionBurst(el, emoji) {
    const box = document.createElement('span');
    box.className = 'reaction-burst';
    for (let i = 0; i < 6; i++) {
        const s = document.createElement('span');
        s.textContent = emoji;
        s.style.setProperty('--dx', (Math.random() * 70 - 35).toFixed(0) + 'px');
        s.style.setProperty('--dy', (-(45 + Math.random() * 45)).toFixed(0) + 'px');
        s.style.animationDelay = (i * 70) + 'ms';
        box.appendChild(s);
    }
    el.appendChild(box);
    setTimeout(() => { if (box.parentNode) box.remove(); }, 1500);
}

// ─── Responder (botón del selector y deslizando) ───
function replyPreviewText(msg) {
    if (msg.type === 'audio') return '🎵 Nota de voz';
    if (msg.type === 'call') return '📞 Llamada';
    if (msg.type === 'image') return '🖼️ Imagen';
    if (msg.type === 'file') return '📎 Archivo';
    if (msg.type === 'poll') return String(msg.text || '📊 Encuesta').slice(0, 200);
    return String(msg.text || '').slice(0, 200);
}
function startReplyTo(msg) {
    if (!activeChatUser || !msg || msg.isDeleted) return;
    const isMine = msg.senderId === auth.currentUser.uid;
    let name = 'Tú';
    if (!isMine) {
        name = activeChatUser.isGroup
            ? (getDisplayName(allUsers.find(u => u.uid === msg.senderId)) || 'Alguien')
            : getDisplayName(activeChatUser);
    }
    prepareReply(msg.id, name, replyPreviewText(msg));
}
function attachSwipeToReply(el, msg) {
    if (msg.isDeleted || msg.type === 'call') return;
    const hint = document.createElement('span');
    hint.className = 'swipe-reply-hint';
    hint.innerHTML = '<i class="fas fa-reply"></i>';
    el.appendChild(hint);
    let sx = 0, sy = 0, dx = 0, mode = null, tracking = false;
    el.addEventListener('touchstart', (e) => {
        const t = e.touches[0];
        sx = t.clientX; sy = t.clientY; dx = 0; mode = null; tracking = true;
        el.classList.remove('swipe-release');
    }, { passive: true });
    el.addEventListener('touchmove', (e) => {
        if (!tracking) return;
        const t = e.touches[0];
        const mx = t.clientX - sx, my = t.clientY - sy;
        if (mode === null && (Math.abs(mx) > 8 || Math.abs(my) > 8)) {
            // Solo cuenta si el gesto es claramente horizontal y hacia la derecha (si no, es scroll)
            mode = (mx > 0 && Math.abs(mx) > Math.abs(my) * 1.5) ? 'h' : 'v';
        }
        if (mode !== 'h') return;
        dx = Math.min(mx, 80);
        el.style.transform = 'translateX(' + dx + 'px)';
        hint.style.opacity = String(Math.min(dx / 60, 1));
    }, { passive: true });
    const finish = () => {
        if (!tracking) return;
        tracking = false;
        const fire = mode === 'h' && dx >= 60;
        el.classList.add('swipe-release');
        el.style.transform = '';
        hint.style.opacity = '0';
        if (fire) {
            if (navigator.vibrate) { try { navigator.vibrate(15); } catch (e) { /* no crítico */ } }
            startReplyTo(msg);
        }
    };
    el.addEventListener('touchend', finish);
    el.addEventListener('touchcancel', finish);
}

// ─── Mensaje fijado en grupos ───
function canPinInActiveGroup() {
    if (!activeChatUser || !activeChatUser.isGroup || !currentUserData) return false;
    return activeChatUser.createdBy === auth.currentUser.uid ||
        ['admin', 'super_admin'].includes(currentUserData.role);
}
async function pinGroupMessage(msg) {
    if (!canPinInActiveGroup() || !msg || msg.type !== 'text') return;
    const sender = allUsers.find(u => u.uid === msg.senderId);
    try {
        await db.collection("groups").doc(activeChatUser.uid).update({
            pinnedMessage: {
                id: msg.id,
                text: String(msg.text || '').slice(0, 200),
                senderName: sender ? getDisplayName(sender) : 'Alguien'
            }
        });
    } catch (e) {
        console.error("Error al fijar el mensaje:", e);
        alert("No se pudo fijar el mensaje: " + e.message);
    }
}
async function unpinGroupMessage() {
    if (!canPinInActiveGroup()) return;
    try {
        await db.collection("groups").doc(activeChatUser.uid).update({
            pinnedMessage: firebase.firestore.FieldValue.delete()
        });
    } catch (e) {
        console.error("Error al quitar el mensaje fijado:", e);
    }
}
function renderPinnedBar() {
    const bar = document.getElementById('pinned-bar');
    if (!bar) return;
    const pm = activeChatUser && activeChatUser.isGroup && activeChatUser.pinnedMessage;
    if (!pm || !pm.text) { bar.style.display = 'none'; return; }
    bar.style.display = 'flex';
    document.getElementById('pinned-text').textContent = (pm.senderName ? pm.senderName + ': ' : '') + pm.text;
    document.getElementById('pinned-unpin').style.display = canPinInActiveGroup() ? '' : 'none';
}
(function setupPinnedBar() {
    const bar = document.getElementById('pinned-bar');
    if (!bar) return;
    document.getElementById('pinned-unpin').addEventListener('click', (e) => { e.stopPropagation(); unpinGroupMessage(); });
    document.getElementById('pinned-text').addEventListener('click', () => {
        const pm = activeChatUser && activeChatUser.pinnedMessage;
        if (!pm) return;
        const target = Array.from(chatMessages.querySelectorAll('.message')).find(m => m.dataset.id === pm.id);
        if (target) {
            target.scrollIntoView({ block: 'center', behavior: 'smooth' });
            target.classList.add('flash-msg');
            setTimeout(() => target.classList.remove('flash-msg'), 1600);
        }
    });
})();

// ─── Fondo del chat y color de las burbujas (cada persona elige el suyo; se guarda en este dispositivo) ───
const LOOK_KEY = 'chatsek-look';
const BG_CHOICES = [['none', 'Normal'], ['balls', '⚽'], ['stars', '⭐'], ['clouds', '☁️'], ['hearts', '💙'], ['dots', '•••'], ['xmas', '🎄']];
const SIZE_CHOICES = [['small', 'A', 12], ['normal', 'A', 15], ['large', 'A', 19]];
const BUBBLE_CHOICES = [['blue', '#42A5F5'], ['green', '#2e9e5b'], ['purple', '#8559d6'], ['pink', '#e0568a'], ['orange', '#e8832a'], ['teal', '#1f9d94'], ['xmas', '#c0392b']];
function loadLook() {
    try {
        const raw = localStorage.getItem(LOOK_KEY);
        const v = JSON.parse(raw || '{}');
        // v3.4.20: en Navidad, quien nunca ha elegido nada ve el chat navideño
        if (!raw && typeof isChristmasSeason === 'function' && isChristmasSeason()) return { bg: 'xmas', bubble: 'xmas', size: 'normal' };
        return {
            bg: BG_CHOICES.some(b => b[0] === v.bg) ? v.bg : 'none',
            bubble: BUBBLE_CHOICES.some(b => b[0] === v.bubble) ? v.bubble : 'blue',
            size: SIZE_CHOICES.some(b => b[0] === v.size) ? v.size : 'normal'
        };
    } catch (e) { return { bg: 'none', bubble: 'blue', size: 'normal' }; }
}
function saveLook(look) { try { localStorage.setItem(LOOK_KEY, JSON.stringify(look)); } catch (e) { /* sin almacenamiento: se aplica solo esta sesión */ } }
function applyLook(look) {
    document.documentElement.setAttribute('data-chatbg', look.bg);
    document.documentElement.setAttribute('data-bubble', look.bubble);
    document.documentElement.setAttribute('data-fontsize', look.size || 'normal');
    document.querySelectorAll('#size-options button').forEach(b => b.classList.toggle('selected', b.dataset.value === (look.size || 'normal')));
    document.querySelectorAll('#bg-options button').forEach(b => b.classList.toggle('selected', b.dataset.value === look.bg));
    document.querySelectorAll('#bubble-options button').forEach(b => b.classList.toggle('selected', b.dataset.value === look.bubble));
}
(function setupLookSettings() {
    const bgBox = document.getElementById('bg-options');
    const buBox = document.getElementById('bubble-options');
    const szBox = document.getElementById('size-options');
    let look = loadLook();
    if (szBox) SIZE_CHOICES.forEach(([val, label, px]) => {
        const b = document.createElement('button');
        b.type = 'button'; b.dataset.value = val; b.textContent = label; b.className = 'look-size-btn';
        b.title = val === 'small' ? 'Letra pequeña' : (val === 'large' ? 'Letra grande' : 'Letra normal');
        b.style.fontSize = px + 'px';
        b.addEventListener('click', () => { look = Object.assign({}, look, { size: val }); saveLook(look); applyLook(look); });
        szBox.appendChild(b);
    });
    if (bgBox) BG_CHOICES.forEach(([val, label]) => {
        const b = document.createElement('button');
        b.type = 'button'; b.dataset.value = val; b.textContent = label; b.className = 'look-bg-btn';
        b.addEventListener('click', () => { look = Object.assign({}, look, { bg: val }); saveLook(look); applyLook(look); });
        bgBox.appendChild(b);
    });
    if (buBox) BUBBLE_CHOICES.forEach(([val, color]) => {
        const b = document.createElement('button');
        b.type = 'button'; b.dataset.value = val; b.className = 'look-bubble-btn';
        b.style.background = color; b.title = val;
        b.addEventListener('click', () => { look = Object.assign({}, look, { bubble: val }); saveLook(look); applyLook(look); });
        buBox.appendChild(b);
    });
    applyLook(look);
})();


// ═══════════════ v3.4.16: actividad, control parental y más ═══════════════

const DAY_NAMES = ['Domingo', 'Lunes', 'Martes', 'Miércoles', 'Jueves', 'Viernes', 'Sábado'];
const MONTH_SHORT = ['ene', 'feb', 'mar', 'abr', 'may', 'jun', 'jul', 'ago', 'sep', 'oct', 'nov', 'dic'];

function dateKey(d) {
    d = d || new Date();
    return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
}
function formatDuration(sec) {
    sec = Math.max(0, Math.round(sec));
    if (sec === 0) return '0 min';
    if (sec < 60) return '<1 min';
    const m = Math.round(sec / 60), h = Math.floor(m / 60), r = m % 60;
    if (h === 0) return m + ' min';
    return r ? (h + ' h ' + r + ' min') : (h + ' h');
}
function formatLimit(min) {
    if (typeof min !== 'number') return 'Sin límite';
    if (min <= 0) return 'Sin tiempo';
    return formatDuration(min * 60);
}
function timeToMin(hhmm) {
    if (typeof hhmm !== 'string') return null;
    const m = /^(\d{1,2}):(\d{2})$/.exec(hhmm);
    if (!m) return null;
    const h = Number(m[1]), mi = Number(m[2]);
    if (h > 23 || mi > 59) return null;
    return h * 60 + mi;
}
function mkEl(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
}
function getUserById(uid) {
    if (currentUserData && currentUserData.uid === uid) return currentUserData;
    return allUsers.find(u => u.uid === uid) || null;
}
function showToast(text, ms) {
    let t = document.getElementById('app-toast');
    if (!t) { t = document.createElement('div'); t.id = 'app-toast'; document.body.appendChild(t); }
    t.textContent = text;
    t.classList.add('show');
    clearTimeout(t._hideTimer);
    t._hideTimer = setTimeout(() => t.classList.remove('show'), ms || 3000);
}

// ─── Tiempo de uso: cada minuto con el chat a la vista se suma a la ficha del día ───
let lastUsageTick = 0;
let usageTodaySeconds = 0;
let usageTodayKey = dateKey();

async function trackUsage() {
    if (!auth.currentUser || parentalLocked) { lastUsageTick = 0; return; }
    const now = Date.now();
    // La primera vez (o tras un hueco, p. ej. pestaña oculta) solo se marca el punto de partida
    if (!lastUsageTick || now - lastUsageTick > 90000) { lastUsageTick = now; return; }
    const elapsed = Math.min(Math.round((now - lastUsageTick) / 1000), 90);
    lastUsageTick = now;
    if (elapsed <= 0) return;
    const key = dateKey();
    if (key !== usageTodayKey) { usageTodayKey = key; usageTodaySeconds = 0; }
    usageTodaySeconds += elapsed;
    try {
        await db.collection('usage').doc(auth.currentUser.uid + '_' + key).set({
            uid: auth.currentUser.uid,
            date: key,
            seconds: firebase.firestore.FieldValue.increment(elapsed)
        }, { merge: true });
    } catch (e) {
        console.warn('No se pudo guardar el tiempo de uso:', e.message);
    }
    checkParentalLimits();
}

// ─── Control parental: aplicación en la cuenta del niño ───
let parentalData = null;
let parentalLocked = false;
let parentalTimer = null;
let parentalUnsub = null;       // v3.4.18: escucha en directo los cambios que hace el SuperAdmin (sin esperar)
let myRequestUnsub = null;      // v3.4.18: escucha si su solicitud de más tiempo sigue pendiente
let myTimeRequestPending = false;
let parentalWarnedKey = '';
const TIME_WARNING_SECONDS = 15 * 60; // aviso "te quedan 15 minutos"

function applyParentalSnapshot(snap) {
    // Un dato "viejo" guardado en el dispositivo que dice "no existe" no sirve: se espera al del servidor
    if (snap && snap.metadata && snap.metadata.fromCache && !snap.exists) return;
    parentalData = snap && snap.exists ? snap.data() : null;
    checkParentalLimits();
}
async function refreshParental() {
    if (!auth.currentUser) return;
    try {
        const pd = await getDocRetry(db.collection('parental').doc(auth.currentUser.uid));
        parentalData = pd.exists ? pd.data() : null;
    } catch (e) {
        console.warn('No se pudo leer el control parental:', e.message);
    }
    checkParentalLimits();
}
async function startParentalWatch() {
    stopParentalWatch();
    if (!auth.currentUser || !currentUserData || currentUserData.role === 'super_admin') return;
    const uid = auth.currentUser.uid;
    usageTodayKey = dateKey();
    usageTodaySeconds = 0;
    try {
        const ud = await db.collection('usage').doc(uid + '_' + usageTodayKey).get();
        if (ud.exists) usageTodaySeconds = ud.data().seconds || 0;
    } catch (e) { /* sin dato previo */ }
    await refreshParental();
    if (!auth.currentUser) return;
    parentalTimer = setInterval(refreshParental, 30000); // red de seguridad; lo normal es el aviso en directo de abajo
    try {
        parentalUnsub = db.collection('parental').doc(uid).onSnapshot(applyParentalSnapshot, (e) => console.warn('Control parental en directo:', e.message));
    } catch (e) { /* queda el sondeo cada 30 s */ }
    try {
        myRequestUnsub = db.collection('timeRequests').doc(uid).onSnapshot((snap) => {
            myTimeRequestPending = !!(snap && snap.exists);
            refreshRequestButtons();
        }, (e) => console.warn('Solicitud de tiempo:', e.message));
    } catch (e) { /* sin estado de la solicitud */ }
}
function stopParentalWatch() {
    clearInterval(parentalTimer);
    parentalTimer = null;
    if (parentalUnsub) { try { parentalUnsub(); } catch (e) { } parentalUnsub = null; }
    if (myRequestUnsub) { try { myRequestUnsub(); } catch (e) { } myRequestUnsub = null; }
    myTimeRequestPending = false;
    parentalData = null;
    hideTimeWarning();
    hideParentalLock();
}
function getTodayBonus(parental, key) {
    if (!parental || parental.bonusDate !== key) return 0;
    return (typeof parental.bonusMinutes === 'number' && parental.bonusMinutes > 0) ? parental.bonusMinutes : 0;
}
function checkParentalLimits() {
    if (isAccountBlocked) { hideParentalLock(); hideTimeWarning(); return; }
    if (!auth.currentUser || !currentUserData || currentUserData.role === 'super_admin') { hideParentalLock(); hideTimeWarning(); return; }
    if (!parentalData || parentalData.enabled === false) { hideParentalLock(); hideTimeWarning(); return; }
    const now = new Date();
    const key = dateKey(now);
    if (key !== usageTodayKey) { usageTodayKey = key; usageTodaySeconds = 0; }
    const mins = now.getHours() * 60 + now.getMinutes();
    const from = timeToMin(parentalData.from), to = timeToMin(parentalData.to);
    if (from !== null && to !== null && (mins < from || mins >= to)) {
        hideTimeWarning();
        showParentalLock('window');
        return;
    }
    const limit = parentalData.limits ? parentalData.limits[String(now.getDay())] : undefined;
    if (typeof limit === 'number') {
        const bonus = getTodayBonus(parentalData, key);
        const effectiveLimit = limit + bonus;
        const left = effectiveLimit * 60 - usageTodaySeconds;
        if (left <= 0) { hideTimeWarning(); showParentalLock('time'); return; }
        if (left <= TIME_WARNING_SECONDS) {
            const wk = key + '|' + effectiveLimit; // si le amplían o reducen el tiempo, vuelve a avisar
            if (parentalWarnedKey !== wk) { parentalWarnedKey = wk; showTimeWarning(left); }
            else if (timeWarningVisible()) updateTimeWarningText(left);
        } else {
            hideTimeWarning();
        }
    } else {
        hideTimeWarning();
    }
    hideParentalLock();
}
function showParentalLock(reason) {
    parentalLocked = true;
    lastUsageTick = 0;
    let el = document.getElementById('parental-lock');
    if (!el) {
        el = document.createElement('div');
        el.id = 'parental-lock';
        el.innerHTML = '<div class="parental-lock-card"><div class="pl-icon"></div><h2 class="pl-title"></h2><p class="pl-text"></p>' +
            '<button type="button" class="btn-login pl-request time-request-btn"></button>' +
            '<button type="button" class="btn-secondary pl-retry">Volver a comprobar</button>' +
            '<button type="button" class="btn-secondary pl-logout">Cerrar sesión</button></div>';
        document.body.appendChild(el);
        el.querySelector('.pl-retry').addEventListener('click', () => { refreshParental(); });
        el.querySelector('.pl-logout').addEventListener('click', () => { btnLogout.click(); });
        el.querySelector('.pl-request').addEventListener('click', (ev) => onTimeRequestClick(ev.currentTarget.dataset.reason || 'time', ev.currentTarget));
    }
    const icon = el.querySelector('.pl-icon'), title = el.querySelector('.pl-title'), text = el.querySelector('.pl-text');
    el.querySelector('.pl-request').dataset.reason = reason === 'window' ? 'window' : 'time';
    if (reason === 'window') {
        icon.textContent = '🌙';
        title.textContent = 'Ahora no es hora de chatear';
        text.textContent = 'Puedes usar el chat de ' + parentalData.from + ' a ' + parentalData.to + '.';
    } else {
        icon.textContent = '⏰';
        title.textContent = 'Se acabó el tiempo de hoy';
        text.textContent = 'Ya has usado todo tu tiempo de chat de hoy. ¡Mañana podrás volver!';
    }
    el.style.display = 'flex';
    refreshRequestButtons();
}
function hideParentalLock() {
    parentalLocked = false;
    const el = document.getElementById('parental-lock');
    if (el) el.style.display = 'none';
}

// ─── v3.4.18: aviso de "te quedan 15 minutos" y solicitud de más tiempo ───
function ensureTimeWarning() {
    let el = document.getElementById('time-warning');
    if (!el) {
        el = document.createElement('div');
        el.id = 'time-warning';
        el.innerHTML = '<button type="button" class="tw-close" title="Cerrar">✕</button><div class="tw-text"></div>' +
            '<button type="button" class="btn-login tw-request time-request-btn"></button>';
        document.body.appendChild(el);
        el.querySelector('.tw-close').addEventListener('click', hideTimeWarning);
        el.querySelector('.tw-request').addEventListener('click', (ev) => onTimeRequestClick('warning', ev.currentTarget));
    }
    return el;
}
function timeWarningText(leftSeconds) {
    const m = Math.max(1, Math.ceil(leftSeconds / 60));
    return '⏳ Te quedan ' + m + (m === 1 ? ' minuto' : ' minutos') + ' de uso';
}
function showTimeWarning(leftSeconds) {
    const el = ensureTimeWarning();
    el.querySelector('.tw-text').textContent = timeWarningText(leftSeconds);
    el.style.display = 'flex';
    refreshRequestButtons();
    try { playNotificationSound(true); } catch (e) { }
}
function updateTimeWarningText(leftSeconds) {
    const el = document.getElementById('time-warning');
    if (el) el.querySelector('.tw-text').textContent = timeWarningText(leftSeconds);
}
function timeWarningVisible() {
    const el = document.getElementById('time-warning');
    return !!el && el.style.display !== 'none';
}
function hideTimeWarning() {
    const el = document.getElementById('time-warning');
    if (el) el.style.display = 'none';
}
function refreshRequestButtons() {
    document.querySelectorAll('.time-request-btn').forEach((b) => {
        if (myTimeRequestPending) {
            b.textContent = '✅ SOLICITUD ENVIADA CON ÉXITO';
            b.disabled = true;
            b.classList.add('sent');
        } else {
            b.textContent = '⏱️ Solicitar más tiempo';
            b.disabled = false;
            b.classList.remove('sent');
        }
    });
}
async function sendTimeRequest(reason) {
    const write = db.collection('timeRequests').doc(auth.currentUser.uid).set({
        uid: auth.currentUser.uid,
        name: String((currentUserData && currentUserData.name) || '').slice(0, 80),
        reason: reason,
        createdAt: firebase.firestore.FieldValue.serverTimestamp()
    });
    // Si en 10 segundos el servidor no confirma, se avisa (la solicitud se enviará sola cuando vuelva la conexión)
    await Promise.race([write, new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), 10000))]);
}
async function onTimeRequestClick(reason, btn) {
    if (!auth.currentUser || myTimeRequestPending) return;
    btn.disabled = true;
    btn.textContent = 'Enviando…';
    try {
        await sendTimeRequest(reason);
        myTimeRequestPending = true;
    } catch (e) {
        showToast('No se pudo enviar la solicitud. Comprueba tu internet e inténtalo otra vez.', 4000);
    }
    refreshRequestButtons();
}

// ─── Contraseña del control parental (se guarda solo un resumen cifrado, nunca la contraseña) ───
function bytesToHex(b) { return Array.from(b).map(x => x.toString(16).padStart(2, '0')).join(''); }
function hexToBytes(h) {
    const a = new Uint8Array(h.length / 2);
    for (let i = 0; i < a.length; i++) a[i] = parseInt(h.substr(i * 2, 2), 16);
    return a;
}
async function hashParentalPassword(pw, saltHex) {
    if (!(window.crypto && window.crypto.subtle)) throw new Error('Tu navegador no permite crear contraseñas seguras aquí.');
    const key = await window.crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
    const bits = await window.crypto.subtle.deriveBits(
        { name: 'PBKDF2', salt: hexToBytes(saltHex), iterations: 100000, hash: 'SHA-256' }, key, 256);
    return bytesToHex(new Uint8Array(bits));
}
// v3.4.18: cada persona con control parental tiene SU PROPIA contraseña (parentalSettings/{uid}).
// La contraseña única antigua (parentalSettings/main) solo se usa para quitar el control a quien ya lo tenía antes.
async function createParentalPassword(uid, pw) {
    const salt = bytesToHex(window.crypto.getRandomValues(new Uint8Array(16)));
    const hash = await hashParentalPassword(pw, salt);
    await db.collection('parentalSettings').doc(uid).set({
        salt: salt, hash: hash, iterations: 100000,
        createdAt: firebase.firestore.FieldValue.serverTimestamp()
    });
}
async function verifyParentalPassword(uid, pw) {
    let d = await getDocRetry(db.collection('parentalSettings').doc(uid));
    if (!d.exists) d = await getDocRetry(db.collection('parentalSettings').doc('main')); // contraseña antigua compartida
    if (!d.exists) return false;
    const v = d.data();
    return (await hashParentalPassword(pw, v.salt)) === v.hash;
}

// ─── Panel de administración con pestañas (la de Actividad es solo para el SuperAdmin) ───
const activityState = { view: 'list', uid: null, timer: null, ui: null, data: null };

// v3.4.17: si Firebase dice "client is offline" (corte momentáneo, pestaña dormida...), se reintenta solo
let FIRESTORE_RETRY_MS = 1200;
function isOfflineError(e) { return !!e && (e.code === 'unavailable' || /offline/i.test(String(e.message || ''))); }
async function getDocRetry(ref, tries) {
    tries = tries || 3;
    for (let i = 1; ; i++) {
        try { return await ref.get(); }
        catch (e) {
            if (!isOfflineError(e) || i >= tries) throw e;
            await new Promise(r => setTimeout(r, FIRESTORE_RETRY_MS));
        }
    }
}
function activityErrorText(e) {
    if (e && e.code === 'permission-denied') return 'Faltan permisos: comprueba que has publicado las reglas nuevas de Firestore (las de la versión 3.4.16 o posterior).';
    if (isOfflineError(e)) return 'Ahora mismo no hay conexión con la base de datos. Comprueba tu internet y pulsa Reintentar. Si sigue igual, recarga la página con Ctrl + F5.';
    return 'No se pudo cargar la actividad: ' + ((e && e.message) || e);
}
function showActivityError(e, retryFn) {
    const root = document.getElementById('activity-content');
    root.innerHTML = '';
    root.appendChild(mkEl('div', 'activity-error', activityErrorText(e)));
    const b = mkEl('button', 'btn-login', 'Reintentar');
    b.type = 'button';
    b.addEventListener('click', retryFn);
    root.appendChild(b);
}

function isSuperAdminNow() { return !!(currentUserData && currentUserData.role === 'super_admin'); }

function prepareAdminTabs() {
    const b = document.getElementById('admin-tab-activity-btn');
    if (b) b.style.display = isSuperAdminNow() ? '' : 'none';
    showAdminTab('users');
}
function showAdminTab(tab) {
    if (tab === 'activity' && !isSuperAdminNow()) tab = 'users';
    document.querySelectorAll('#admin-tabs button').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
    document.getElementById('admin-tab-users').style.display = tab === 'users' ? '' : 'none';
    document.getElementById('admin-tab-activity').style.display = tab === 'activity' ? '' : 'none';
    if (tab === 'activity') showActivityList(); else stopActivityRefresh();
}
document.querySelectorAll('#admin-tabs button').forEach(b => b.addEventListener('click', () => showAdminTab(b.dataset.tab)));
closeAdminModal.addEventListener('click', stopActivityRefresh);

function startActivityRefresh() {
    stopActivityRefresh();
    activityState.timer = setInterval(() => {
        if (!adminModal.classList.contains('active')) return;
        if (activityState.view === 'list') { showActivityList(true); return; }
        const u = activityState.ui;
        // No se refresca el detalle mientras se está escribiendo o ajustando el tiempo extra
        if (activityState.uid && u && !u.customOpen && !u.extraCustomOpen && !u.windowOpen && !u.removeOpen && !u.creatingPw && u.mode !== 'request') showActivityDetail(activityState.uid, true);
    }, 60000);
}
function stopActivityRefresh() {
    clearInterval(activityState.timer);
    activityState.timer = null;
}

async function showActivityList(quiet) {
    activityState.view = 'list';
    activityState.uid = null;
    const root = document.getElementById('activity-content');
    if (!quiet || !root.firstChild) root.innerHTML = '<div class="activity-loading">Cargando…</div>';
    startActivityRefresh();
    try {
        const today = dateKey();
        const [usageSnap, parSnap] = await Promise.all([
            db.collection('usage').where('date', '==', today).get(),
            db.collection('parental').get()
        ]);
        if (activityState.view !== 'list') return;
        const secs = {};
        usageSnap.forEach(d => { const v = d.data(); if (v && v.uid) secs[v.uid] = v.seconds || 0; });
        const guarded = new Set();
        parSnap.forEach(d => { if (d.data().enabled !== false) guarded.add(d.id); });

        const people = [];
        const seen = new Set();
        [currentUserData].concat(allUsers).forEach(u => { if (u && !seen.has(u.uid)) { seen.add(u.uid); people.push(u); } });
        people.sort((a, b) => ((secs[b.uid] || 0) - (secs[a.uid] || 0)) || String(a.name).localeCompare(String(b.name)));

        root.innerHTML = '';
        const now = new Date();
        const head = mkEl('div', 'activity-head');
        head.appendChild(mkEl('span', 'activity-head-title', 'Tiempo de uso de hoy'));
        head.appendChild(mkEl('span', 'activity-head-date', DAY_NAMES[now.getDay()] + ' ' + now.getDate() + ' ' + MONTH_SHORT[now.getMonth()]));
        root.appendChild(head);
        const list = mkEl('div', 'activity-list');
        people.forEach(u => {
            const row = mkEl('div', 'activity-row');
            row.tabIndex = 0;
            const left = mkEl('div', 'activity-name');
            const img = document.createElement('img');
            img.className = 'activity-avatar';
            img.alt = '';
            img.src = getAvatarUrl(u, 'random', 40);
            left.appendChild(img);
            left.appendChild(mkEl('span', 'activity-name-text', u.name));
            if (guarded.has(u.uid)) { const s = mkEl('span', 'activity-shield', '🛡️'); s.title = 'Control parental activo'; left.appendChild(s); }
            if (timeRequests[u.uid]) { const rq = mkEl('span', 'activity-request', '⏱️ pide tiempo'); left.appendChild(rq); }
            row.appendChild(left);
            row.appendChild(mkEl('div', 'activity-time', formatDuration(secs[u.uid] || 0)));
            const open = () => showActivityDetail(u.uid);
            row.addEventListener('click', open);
            row.addEventListener('keydown', (e) => { if (e.key === 'Enter') open(); });
            list.appendChild(row);
        });
        root.appendChild(list);
        if ((usageSnap.metadata && usageSnap.metadata.fromCache) || (parSnap.metadata && parSnap.metadata.fromCache)) {
            root.insertBefore(mkEl('div', 'activity-warning', '⚠️ Datos guardados en este dispositivo: no hay conexión con el servidor, puede no estar al día.'), list);
        }
    } catch (e) {
        showActivityError(e, () => showActivityList());
    }
}

function defaultActivityUi(mode) {
    return {
        mode: mode === 'request' ? 'request' : 'normal',
        extraMinutes: 30,
        extraCustomOpen: false,
        weekday: new Date().getDay(),
        customOpen: false,
        windowOpen: false,
        removeOpen: false,
        creatingPw: false,
        msg: ''
    };
}
async function showActivityDetail(uid, quiet, mode) {
    activityState.view = 'detail';
    activityState.uid = uid;
    const root = document.getElementById('activity-content');
    if (!quiet) root.innerHTML = '<div class="activity-loading">Cargando…</div>';
    startActivityRefresh();
    try {
        const [uSnap, pDoc] = await Promise.all([
            db.collection('usage').where('uid', '==', uid).get(),
            getDocRetry(db.collection('parental').doc(uid))
        ]);
        if (activityState.view !== 'detail' || activityState.uid !== uid) return;
        const byDate = {};
        uSnap.forEach(d => { const v = d.data(); if (v && v.date) byDate[v.date] = v.seconds || 0; });
        if (quiet && activityState.ui) {
            if (mode) activityState.ui.mode = mode === 'request' ? 'request' : 'normal';
        } else {
            activityState.ui = defaultActivityUi(mode);
        }
        activityState.data = { byDate: byDate, parental: pDoc.exists ? pDoc.data() : null };
        renderActivityDetail();
        if (uSnap.metadata && uSnap.metadata.fromCache) {
            const w2 = mkEl('div', 'activity-warning', '⚠️ Datos guardados en este dispositivo: no hay conexión con el servidor, puede no estar al día.');
            root.insertBefore(w2, root.firstChild);
        }
    } catch (e) {
        showActivityError(e, () => showActivityDetail(uid, false, mode));
    }
}

function renderActivityDetail() {
    const root = document.getElementById('activity-content');
    root.innerHTML = '';
    const uid = activityState.uid;
    const user = getUserById(uid) || { name: 'Usuario' };
    const byDate = activityState.data.byDate;
    const parental = activityState.data.parental;
    const ui = activityState.ui || defaultActivityUi();

    const back = mkEl('button', 'activity-back', '← Volver a la lista');
    back.type = 'button';
    back.addEventListener('click', () => showActivityList());
    root.appendChild(back);

    const card = mkEl('div', 'activity-card');
    card.appendChild(mkEl('h3', 'activity-username', user.name));
    if (timeRequests[uid]) {
        const note = mkEl('div', 'activity-request-note');
        note.appendChild(mkEl('div', '', '⏱️ ' + user.name + ' ' + (REQUEST_REASONS[timeRequests[uid].reason] || 'pide más tiempo') + '.'));
        if (ui.mode !== 'request' && parental && parental.enabled !== false) {
            const actions = mkEl('div', 'activity-request-actions');
            const grantBtn = mkEl('button', '', '⏱️ Dar tiempo extra para hoy');
            grantBtn.type = 'button';
            grantBtn.addEventListener('click', () => { ui.mode = 'request'; ui.extraMinutes = 30; ui.msg = ''; renderActivityDetail(); });
            actions.appendChild(grantBtn);
            note.appendChild(actions);
        }
        card.appendChild(note);
    }
    renderParentalSection(card, uid, parental, byDate);

    const today = new Date();
    const todayKey = dateKey(today);
    const days = mkEl('div', 'activity-days');
    for (let i = 0; i < 14; i++) {
        const d = new Date(today.getFullYear(), today.getMonth(), today.getDate() - i);
        const dk = dateKey(d);
        const secs = byDate[dk] || 0;
        const baseLim = (parental && parental.enabled !== false && parental.limits) ? parental.limits[String(d.getDay())] : undefined;
        const bonus = (i === 0 && parental && parental.enabled !== false) ? getTodayBonus(parental, todayKey) : 0;
        const effLim = typeof baseLim === 'number' ? baseLim + bonus : undefined;
        const row = mkEl('div', 'activity-day-row' + (typeof effLim === 'number' && secs > effLim * 60 ? ' over' : ''));
        const label = mkEl('span', 'activity-day-label', DAY_NAMES[d.getDay()] + ' ' + d.getDate() + ' ');
        label.appendChild(mkEl('small', '', MONTH_SHORT[d.getMonth()] + (i === 0 ? ' · hoy' : '')));
        row.appendChild(label);
        row.appendChild(mkEl('span', 'activity-day-time', formatDuration(secs)));
        days.appendChild(row);
    }
    card.appendChild(days);
    root.appendChild(card);
}

// v3.4.18: al guardar, la pantalla se actualiza AL INSTANTE y el guardado va por detrás (si falla, se vuelve a lo real)
async function saveParentalFields(uid, fields, opts) {
    const d = activityState.data;
    if (d && d.parental) {
        const p = Object.assign({}, d.parental, { limits: Object.assign({}, d.parental.limits || {}) });
        Object.keys(fields).forEach((k) => {
            if (k.indexOf('limits.') === 0) p.limits[k.slice(7)] = fields[k]; else p[k] = fields[k];
        });
        d.parental = p;
        renderActivityDetail();
    }
    try {
        await db.collection('parental').doc(uid).update(Object.assign({ updatedAt: firebase.firestore.FieldValue.serverTimestamp() }, fields));
    } catch (e) {
        await showActivityDetail(uid, true).catch(() => { });
        throw e;
    }
    if (!opts || opts.clearRequest !== false) clearTimeRequest(uid); // al darle tiempo o cambiar horario, su solicitud queda atendida
}
async function enableParental(uid) {
    const limits = {};
    for (let i = 0; i < 7; i++) limits[String(i)] = 60;
    const data = { enabled: true, limits: limits, from: '08:00', to: '21:00' };
    activityState.ui = defaultActivityUi();
    if (activityState.data) activityState.data.parental = Object.assign({}, data);
    renderActivityDetail();
    try {
        await db.collection('parental').doc(uid).set(Object.assign({ updatedAt: firebase.firestore.FieldValue.serverTimestamp() }, data));
    } catch (e) {
        await showActivityDetail(uid, true).catch(() => { });
        throw e;
    }
}
function onParentalButtonClick(uid) {
    // Cada persona necesita su propia contraseña: siempre se pide crearla al activar
    activityState.ui.creatingPw = true;
    activityState.ui.msg = '';
    renderActivityDetail();
}

// ─── v3.4.18: solicitudes de más tiempo (las ve y atiende solo el SuperAdmin) ───
let timeRequestsUnsub = null;
let timeRequestsReady = false;
const timeRequests = {};
const REQUEST_REASONS = {
    time: 'se ha quedado sin tiempo y pide más',
    window: 'quiere chatear fuera de su horario',
    warning: 'está a punto de quedarse sin tiempo y pide más'
};
function requestMillis(r) { return r && r.createdAt && typeof r.createdAt.toMillis === 'function' ? r.createdAt.toMillis() : 0; }
function requestName(uid) {
    const u = getUserById(uid);
    return (u && u.name) || (timeRequests[uid] && timeRequests[uid].name) || 'Alguien';
}
function startTimeRequestsWatch() {
    stopTimeRequestsWatch();
    if (!isSuperAdminNow()) return;
    timeRequestsReady = false;
    try {
        timeRequestsUnsub = db.collection('timeRequests').onSnapshot((snap) => {
            snap.docChanges().forEach((c) => {
                if (c.type === 'removed') { delete timeRequests[c.doc.id]; return; }
                const isNew = !timeRequests[c.doc.id];
                timeRequests[c.doc.id] = c.doc.data();
                if (isNew && timeRequestsReady) {
                    try { playNotificationSound(true); } catch (e) { }
                    showToast('⏱️ ' + requestName(c.doc.id) + ' pide más tiempo', 5000);
                }
            });
            timeRequestsReady = true;
            renderTimeRequests();
        }, (e) => console.warn('Solicitudes de tiempo:', e.message));
    } catch (e) { console.warn('Solicitudes de tiempo:', e.message); }
}
function stopTimeRequestsWatch() {
    if (timeRequestsUnsub) { try { timeRequestsUnsub(); } catch (e) { } timeRequestsUnsub = null; }
    Object.keys(timeRequests).forEach((k) => delete timeRequests[k]);
    timeRequestsReady = false;
    renderTimeRequests();
}
function updateActivityTabBadge() {
    const b = document.getElementById('admin-tab-activity-btn');
    if (!b) return;
    const n = Object.keys(timeRequests).length;
    b.textContent = '⏱️ Actividad' + (n ? ' (' + n + ')' : '');
}
function renderTimeRequests() {
    updateActivityTabBadge();
    // Si se está viendo la ficha de ese usuario, su aviso de solicitud aparece/desaparece al momento
    try {
        const au = activityState.uid, ui = activityState.ui;
        if (activityState.view === 'detail' && au && activityState.data && adminModal.classList.contains('active')) {
            const has = !!document.querySelector('.activity-request-note');
            if (has && !timeRequests[au]) { document.querySelector('.activity-request-note').remove(); }
            else if (!has && timeRequests[au] && ui && !ui.customOpen && !ui.extraCustomOpen && !ui.windowOpen && !ui.removeOpen && !ui.creatingPw && ui.mode !== 'request') renderActivityDetail();
        }
    } catch (e) { /* solo adorno */ }
    const ids = Object.keys(timeRequests).sort((a, b) => requestMillis(timeRequests[a]) - requestMillis(timeRequests[b]));
    let box = document.getElementById('time-requests');
    if (!isSuperAdminNow() || ids.length === 0) { if (box) { box.innerHTML = ''; box.style.display = 'none'; } return; }
    if (!box) { box = document.createElement('div'); box.id = 'time-requests'; document.body.appendChild(box); }
    box.innerHTML = '';
    box.style.display = 'flex';
    ids.forEach((uid) => {
        const r = timeRequests[uid];
        const item = mkEl('div', 'time-request-item');
        item.tabIndex = 0;
        const body = mkEl('div', 'tr-body');
        const line = mkEl('div', 'tr-line');
        line.appendChild(mkEl('strong', 'tr-name', requestName(uid)));
        line.appendChild(mkEl('span', 'tr-text', ' ' + (REQUEST_REASONS[r.reason] || 'pide más tiempo')));
        body.appendChild(line);
        body.appendChild(mkEl('div', 'tr-hint', 'Toca aquí para darle tiempo'));
        const x = mkEl('button', 'tr-dismiss', '✕');
        x.type = 'button'; x.title = 'Descartar';
        x.addEventListener('click', (e) => { e.stopPropagation(); dismissTimeRequest(uid); });
        item.addEventListener('click', () => openTimeRequest(uid));
        item.addEventListener('keydown', (e) => { if (e.key === 'Enter') openTimeRequest(uid); });
        item.appendChild(body); item.appendChild(x);
        box.appendChild(item);
    });
}
function openTimeRequest(uid) {
    if (!adminModal.classList.contains('active')) btnAdminPanel.click();
    showAdminTab('activity');
    showActivityDetail(uid, false, 'request');
}
function dismissTimeRequest(uid) {
    db.collection('timeRequests').doc(uid).delete().catch((e) => console.warn('No se pudo descartar:', e.message));
}
function clearTimeRequest(uid) {
    if (!timeRequests[uid]) return;
    dismissTimeRequest(uid);
}

function renderParentalSection(container, uid, parental, byDate) {
    const ui = activityState.ui;
    const sec = mkEl('div', 'parental-section');
    const enabled = !!(parental && parental.enabled !== false);

    if (!enabled) {
        if (ui.creatingPw) {
            const pname = (getUserById(uid) || { name: 'este usuario' }).name;
            sec.appendChild(mkEl('h4', 'parental-title', 'Crea la contraseña de control parental de ' + pname));
            sec.appendChild(mkEl('p', 'parental-help', 'Cada persona tiene la suya. La necesitarás para quitarle el control parental a ' + pname + '. Guárdala bien.'));
            const p1 = mkEl('input'); p1.type = 'password'; p1.placeholder = 'Contraseña (mínimo 4 caracteres)'; p1.autocomplete = 'new-password';
            const p2 = mkEl('input'); p2.type = 'password'; p2.placeholder = 'Repite la contraseña'; p2.autocomplete = 'new-password';
            const msg = mkEl('div', 'parental-msg');
            const ok = mkEl('button', 'btn-login parental-btn', 'Guardar y activar'); ok.type = 'button';
            const cancel = mkEl('button', 'btn-secondary parental-btn', 'Cancelar'); cancel.type = 'button';
            ok.addEventListener('click', async () => {
                if (p1.value.length < 4) { msg.textContent = 'La contraseña debe tener al menos 4 caracteres.'; return; }
                if (p1.value !== p2.value) { msg.textContent = 'Las contraseñas no coinciden.'; return; }
                try {
                    ok.disabled = true;
                    await createParentalPassword(uid, p1.value);
                    await enableParental(uid);
                } catch (e) { ok.disabled = false; msg.textContent = 'Error: ' + e.message; }
            });
            cancel.addEventListener('click', () => { ui.creatingPw = false; renderActivityDetail(); });
            [p1, p2, msg, ok, cancel].forEach(n => sec.appendChild(n));
        } else {
            const b = mkEl('button', 'btn-login parental-btn', '🛡️ Control parental');
            b.type = 'button';
            b.addEventListener('click', () => onParentalButtonClick(uid));
            sec.appendChild(b);
            if (ui.msg) sec.appendChild(mkEl('div', 'parental-msg', ui.msg));
        }
        container.appendChild(sec);
        return;
    }

    const todayNow = new Date();
    const todayKey = dateKey(todayNow);
    const todayWd = todayNow.getDay();
    const todayBaseLimit = parental.limits ? parental.limits[String(todayWd)] : undefined;
    const todayBonus = getTodayBonus(parental, todayKey);
    const usedToday = byDate[todayKey] || 0;

    // ── Modo "Solicitud de más tiempo": la barrita da tiempo EXTRA solo para hoy ──
    if (ui.mode === 'request') {
        const modeBar = mkEl('div', 'extra-time-mode-bar');
        modeBar.appendChild(mkEl('div', 'parental-active', '⏱️ Dar tiempo extra para hoy'));
        const switchBtn = mkEl('button', 'activity-back', '📅 Editar horario semanal');
        switchBtn.type = 'button';
        switchBtn.style.padding = '0';
        switchBtn.addEventListener('click', () => { ui.mode = 'normal'; ui.msg = ''; renderActivityDetail(); });
        modeBar.appendChild(switchBtn);
        sec.appendChild(modeBar);

        const baseText = typeof todayBaseLimit === 'number' ? formatLimit(todayBaseLimit) : 'Sin límite';
        const usedLine = 'Hoy ha usado ' + formatDuration(usedToday) +
            (typeof todayBaseLimit === 'number'
                ? ' (límite normal ' + baseText + (todayBonus > 0 ? ' + ' + formatDuration(todayBonus * 60) + ' extra' : '') + ')'
                : '');
        sec.appendChild(mkEl('div', 'parental-used', usedLine));

        const chosenExtra = (typeof ui.extraMinutes === 'number' && ui.extraMinutes >= 0) ? ui.extraMinutes : 30;
        const bigExtra = mkEl('div', 'parental-big', '+' + formatDuration(chosenExtra * 60) + ' extra hoy');
        sec.appendChild(bigExtra);

        const previewLine = mkEl('div', 'parental-help');
        const updateExtraPreview = (extraMin) => {
            bigExtra.textContent = '+' + formatDuration(extraMin * 60) + ' extra hoy';
            if (typeof todayBaseLimit === 'number') {
                const newTotal = todayBaseLimit + todayBonus + extraMin;
                previewLine.textContent = 'Total hoy: ' + formatLimit(newTotal) + ' (no cambia su horario semanal de los ' + DAY_NAMES[todayWd].toLowerCase() + 's).';
            } else {
                previewLine.textContent = 'No cambia su horario semanal. Mañana volverá a su límite normal.';
            }
        };
        updateExtraPreview(chosenExtra);
        sec.appendChild(previewLine);

        const slider = mkEl('input', 'parental-slider');
        slider.type = 'range'; slider.min = '0'; slider.max = '480'; slider.step = '15';
        slider.value = String(Math.min(480, Math.round(chosenExtra / 15) * 15));
        slider.addEventListener('input', () => {
            ui.extraMinutes = Number(slider.value);
            updateExtraPreview(ui.extraMinutes);
        });
        sec.appendChild(slider);
        const scale = mkEl('div', 'parental-scale');
        ['0', '1 h', '2 h', '3 h', '4 h', '5 h', '6 h', '7 h', '8 h'].forEach(t => scale.appendChild(mkEl('span', '', t)));
        sec.appendChild(scale);

        const giveBtn = mkEl('button', 'btn-login parental-btn', '✅ Dar tiempo extra');
        giveBtn.type = 'button';
        giveBtn.addEventListener('click', async () => {
            const addMin = Math.round(Number(ui.extraMinutes || 0));
            if (addMin <= 0) { ui.msg = 'Elige cuántos minutos extra quieres dar (mayor que 0).'; renderActivityDetail(); return; }
            try {
                giveBtn.disabled = true;
                ui.msg = '';
                const newBonusTotal = todayBonus + addMin;
                await saveParentalFields(uid, { bonusDate: todayKey, bonusMinutes: newBonusTotal }, { clearRequest: true });
                showToast('✅ +' + formatDuration(addMin * 60) + ' extra concedidos para hoy');
                ui.extraMinutes = 30;
            } catch (e) {
                ui.msg = 'Error: ' + e.message;
                renderActivityDetail();
            }
        });
        sec.appendChild(giveBtn);

        // Opción para escribir minutos extra exactos (ej. 20 min)
        const cBtn = mkEl('button', 'btn-secondary parental-btn', '⏱️ Personalizar minutos extra');
        cBtn.type = 'button';
        cBtn.addEventListener('click', () => { ui.extraCustomOpen = !ui.extraCustomOpen; renderActivityDetail(); });
        sec.appendChild(cBtn);
        if (ui.extraCustomOpen) {
            const row = mkEl('div', 'parental-inline');
            const n = mkEl('input'); n.type = 'number'; n.min = '1'; n.max = '1440'; n.step = '1';
            n.placeholder = 'Minutos extra (ej. 20)'; n.value = String(chosenExtra);
            const ok = mkEl('button', 'btn-login', 'Dar'); ok.type = 'button';
            const msg = mkEl('div', 'parental-msg');
            ok.addEventListener('click', async () => {
                const v = Number(n.value);
                if (n.value === '' || !Number.isInteger(v) || v < 1 || v > 1440) { msg.textContent = 'Escribe un número entero entre 1 y 1440.'; return; }
                try {
                    ok.disabled = true;
                    ui.extraCustomOpen = false;
                    await saveParentalFields(uid, { bonusDate: todayKey, bonusMinutes: todayBonus + v }, { clearRequest: true });
                    showToast('✅ +' + formatDuration(v * 60) + ' extra concedidos para hoy');
                } catch (e) { ui.msg = 'Error: ' + e.message; renderActivityDetail(); }
            });
            row.appendChild(n); row.appendChild(ok);
            sec.appendChild(row); sec.appendChild(msg);
        }

        if (todayBonus > 0) {
            const clearBonusBtn = mkEl('button', 'btn-secondary parental-btn', 'Quitar los ' + formatDuration(todayBonus * 60) + ' extra de hoy');
            clearBonusBtn.type = 'button';
            clearBonusBtn.addEventListener('click', async () => {
                try {
                    await saveParentalFields(uid, { bonusDate: todayKey, bonusMinutes: 0 }, { clearRequest: false });
                    showToast('Tiempo extra de hoy eliminado');
                } catch (e) { ui.msg = 'Error: ' + e.message; renderActivityDetail(); }
            });
            sec.appendChild(clearBonusBtn);
        }

        // También acceso rápido al horario por si la solicitud era por estar fuera de hora
        const wBtn = mkEl('button', 'btn-secondary parental-btn', '🕐 Cambiar horario permitido');
        wBtn.type = 'button';
        wBtn.addEventListener('click', () => { ui.windowOpen = !ui.windowOpen; renderActivityDetail(); });
        sec.appendChild(wBtn);
        sec.appendChild(mkEl('div', 'parental-used', 'Ahora: de ' + (parental.from || '--:--') + ' a ' + (parental.to || '--:--') + ' (todos los días)'));
        if (ui.windowOpen) {
            const row = mkEl('div', 'parental-inline');
            const f = mkEl('input'); f.type = 'time'; f.value = parental.from || '08:00';
            const t = mkEl('input'); t.type = 'time'; t.value = parental.to || '21:00';
            const ok = mkEl('button', 'btn-login', 'Guardar'); ok.type = 'button';
            const msg = mkEl('div', 'parental-msg');
            ok.addEventListener('click', async () => {
                const a = timeToMin(f.value), b = timeToMin(t.value);
                if (a === null || b === null) { msg.textContent = 'Elige las dos horas.'; return; }
                if (a >= b) { msg.textContent = 'La hora de inicio debe ser antes que la de fin.'; return; }
                try { ui.windowOpen = false; await saveParentalFields(uid, { from: f.value, to: t.value }, { clearRequest: true }); }
                catch (e) { ui.msg = 'Error: ' + e.message; renderActivityDetail(); }
            });
            row.appendChild(f); row.appendChild(mkEl('span', 'parental-to', 'a')); row.appendChild(t); row.appendChild(ok);
            sec.appendChild(row); sec.appendChild(msg);
        }

        if (ui.msg) sec.appendChild(mkEl('div', 'parental-msg', ui.msg));
        container.appendChild(sec);
        return;
    }

    // ── Modo normal: editar límite semanal recurrente (L-D) ──
    const wd = ui.weekday;
    const limitRaw = parental.limits ? parental.limits[String(wd)] : undefined;
    sec.appendChild(mkEl('div', 'parental-active', '🛡️ Control parental activo (horario semanal)'));

    // Días de la semana (lunes primero)
    const chips = mkEl('div', 'parental-days');
    [[1, 'L'], [2, 'M'], [3, 'X'], [4, 'J'], [5, 'V'], [6, 'S'], [0, 'D']].forEach(([d, l]) => {
        const c = mkEl('button', 'parental-day' + (d === wd ? ' selected' : ''), l);
        c.type = 'button'; c.title = DAY_NAMES[d];
        c.addEventListener('click', () => { ui.weekday = d; renderActivityDetail(); });
        chips.appendChild(c);
    });
    sec.appendChild(chips);

    // Tiempo de ese día, en grande
    const big = mkEl('div', 'parental-big', DAY_NAMES[wd] + ': ' + formatLimit(limitRaw));
    sec.appendChild(big);
    if (wd === todayWd) {
        sec.appendChild(mkEl('div', 'parental-used', 'Hoy ha usado ' + formatDuration(usedToday) +
            (typeof limitRaw === 'number'
                ? ' de ' + formatLimit(limitRaw + todayBonus) + (todayBonus > 0 ? ' (normal ' + formatLimit(limitRaw) + ' + ' + formatDuration(todayBonus * 60) + ' extra)' : '')
                : '')));
    }
    const dn = DAY_NAMES[wd].toLowerCase();
    sec.appendChild(mkEl('div', 'parental-help', 'Se repite todos los ' + (dn.endsWith('s') ? dn : dn + 's') + '.'));

    // Barra de media hora en media hora
    const slider = mkEl('input', 'parental-slider');
    slider.type = 'range'; slider.min = '0'; slider.max = '480'; slider.step = '30';
    slider.value = String(Math.min(480, Math.round((typeof limitRaw === 'number' ? limitRaw : 0) / 30) * 30));
    slider.addEventListener('input', () => { big.textContent = DAY_NAMES[wd] + ': ' + formatLimit(Number(slider.value)); });
    slider.addEventListener('change', async () => {
        try { await saveParentalFields(uid, { ['limits.' + wd]: Number(slider.value) }, { clearRequest: false }); }
        catch (e) { ui.msg = 'Error: ' + e.message; renderActivityDetail(); }
    });
    sec.appendChild(slider);
    const scale = mkEl('div', 'parental-scale');
    ['0', '1 h', '2 h', '3 h', '4 h', '5 h', '6 h', '7 h', '8 h'].forEach(t => scale.appendChild(mkEl('span', '', t)));
    sec.appendChild(scale);

    // Personalizar tiempo (p. ej. 24 min)
    const cBtn = mkEl('button', 'btn-secondary parental-btn', '⏱️ Personalizar tiempo');
    cBtn.type = 'button';
    cBtn.addEventListener('click', () => { ui.customOpen = !ui.customOpen; renderActivityDetail(); });
    sec.appendChild(cBtn);
    if (ui.customOpen) {
        const row = mkEl('div', 'parental-inline');
        const n = mkEl('input'); n.type = 'number'; n.min = '0'; n.max = '1440'; n.step = '1';
        n.placeholder = 'Minutos (ej. 24)'; n.value = typeof limitRaw === 'number' ? String(limitRaw) : '';
        const ok = mkEl('button', 'btn-login', 'Guardar'); ok.type = 'button';
        const msg = mkEl('div', 'parental-msg');
        ok.addEventListener('click', async () => {
            const v = Number(n.value);
            if (n.value === '' || !Number.isInteger(v) || v < 0 || v > 1440) { msg.textContent = 'Escribe un número de minutos entre 0 y 1440.'; return; }
            try { ui.customOpen = false; await saveParentalFields(uid, { ['limits.' + wd]: v }); }
            catch (e) { ui.msg = 'Error: ' + e.message; renderActivityDetail(); }
        });
        row.appendChild(n); row.appendChild(ok);
        sec.appendChild(row); sec.appendChild(msg);
    }

    // Hora a la que puede estar
    const wBtn = mkEl('button', 'btn-secondary parental-btn', '🕐 Hora a la que puede estar');
    wBtn.type = 'button';
    wBtn.addEventListener('click', () => { ui.windowOpen = !ui.windowOpen; renderActivityDetail(); });
    sec.appendChild(wBtn);
    sec.appendChild(mkEl('div', 'parental-used', 'Ahora: de ' + (parental.from || '--:--') + ' a ' + (parental.to || '--:--') + ' (todos los días)'));
    if (ui.windowOpen) {
        const row = mkEl('div', 'parental-inline');
        const f = mkEl('input'); f.type = 'time'; f.value = parental.from || '08:00';
        const t = mkEl('input'); t.type = 'time'; t.value = parental.to || '21:00';
        const ok = mkEl('button', 'btn-login', 'Guardar'); ok.type = 'button';
        const msg = mkEl('div', 'parental-msg');
        ok.addEventListener('click', async () => {
            const a = timeToMin(f.value), b = timeToMin(t.value);
            if (a === null || b === null) { msg.textContent = 'Elige las dos horas.'; return; }
            if (a >= b) { msg.textContent = 'La hora de inicio debe ser antes que la de fin.'; return; }
            try { ui.windowOpen = false; await saveParentalFields(uid, { from: f.value, to: t.value }); }
            catch (e) { ui.msg = 'Error: ' + e.message; renderActivityDetail(); }
        });
        row.appendChild(f); row.appendChild(mkEl('span', 'parental-to', 'a')); row.appendChild(t); row.appendChild(ok);
        sec.appendChild(row); sec.appendChild(msg);
    }

    if (ui.msg) sec.appendChild(mkEl('div', 'parental-msg', ui.msg));

    // Quitar control parental (pide la contraseña)
    const rBtn = mkEl('button', 'parental-remove', '🛑 Quitar control parental');
    rBtn.type = 'button';
    rBtn.addEventListener('click', () => { ui.removeOpen = !ui.removeOpen; renderActivityDetail(); });
    sec.appendChild(rBtn);
    if (ui.removeOpen) {
        const row = mkEl('div', 'parental-inline');
        const pw = mkEl('input'); pw.type = 'password'; pw.placeholder = 'Contraseña de control parental de esta persona'; pw.autocomplete = 'off';
        const ok = mkEl('button', 'parental-remove', 'Confirmar'); ok.type = 'button';
        const msg = mkEl('div', 'parental-msg');
        ok.addEventListener('click', async () => {
            try {
                ok.disabled = true;
                if (!(await verifyParentalPassword(uid, pw.value))) { ok.disabled = false; msg.textContent = 'Contraseña incorrecta.'; return; }
                await db.collection('parental').doc(uid).delete();
                try { await db.collection('parentalSettings').doc(uid).delete(); } catch (e2) { /* sin contraseña propia (cuenta antigua) */ }
                clearTimeRequest(uid);
                activityState.ui = defaultActivityUi();
                await showActivityDetail(uid, true);
            } catch (e) { ok.disabled = false; msg.textContent = 'Error: ' + e.message; }
        });
        row.appendChild(pw); row.appendChild(ok);
        sec.appendChild(row); sec.appendChild(msg);
    }
    container.appendChild(sec);
}

// ─── Nº5 Encuestas en grupos ───
const pollBtn = document.getElementById('poll-btn');
const pollModal = document.getElementById('poll-modal');
function updatePollButton() {
    if (pollBtn) pollBtn.style.display = (activeChatUser && activeChatUser.isGroup) ? '' : 'none';
}
if (pollBtn && pollModal) {
    pollBtn.addEventListener('click', () => {
        if (!activeChatUser || !activeChatUser.isGroup) return;
        pollModal.querySelectorAll('input').forEach(i => { i.value = ''; });
        document.getElementById('poll-error').textContent = '';
        pollModal.classList.add('active');
        document.getElementById('poll-question').focus();
    });
    document.getElementById('close-poll-modal').addEventListener('click', () => pollModal.classList.remove('active'));
    document.getElementById('btn-send-poll').addEventListener('click', sendPoll);
}
async function sendPoll() {
    const q = document.getElementById('poll-question').value.trim();
    const opts = Array.from(pollModal.querySelectorAll('.poll-option-input')).map(i => i.value.trim()).filter(Boolean);
    const err = document.getElementById('poll-error');
    if (!q) { err.textContent = 'Escribe la pregunta.'; return; }
    if (opts.length < 2) { err.textContent = 'Pon al menos 2 opciones.'; return; }
    if (hasProfanity([q].concat(opts).join(' '))) { pollModal.classList.remove('active'); applyStrike(); return; }
    pollModal.classList.remove('active');
    await sendMessage('📊 ' + q, 'poll', false, { poll: { question: q, options: opts.slice(0, 4) } });
}
function buildPollBox(box, msg) {
    const opts = msg.poll.options.slice(0, 4).map(String);
    const votes = msg.votes || {};
    const myUid = auth.currentUser.uid;
    const counts = opts.map(() => 0);
    let total = 0;
    Object.values(votes).forEach(v => { if (Number.isInteger(v) && v >= 0 && v < opts.length) { counts[v]++; total++; } });
    box.querySelector('.poll-q').textContent = '📊 ' + String(msg.poll.question || '');
    const list = box.querySelector('.poll-opts');
    opts.forEach((label, i) => {
        const pct = total ? Math.round(counts[i] * 100 / total) : 0;
        const b = mkEl('button', 'poll-opt' + (votes[myUid] === i ? ' mine' : ''));
        b.type = 'button';
        const bar = mkEl('span', 'poll-bar'); bar.style.width = pct + '%';
        b.appendChild(bar);
        b.appendChild(mkEl('span', 'poll-label', label));
        b.appendChild(mkEl('span', 'poll-count', counts[i] + (total ? ' · ' + pct + '%' : '')));
        b.addEventListener('click', () => votePoll(msg.id, i));
        list.appendChild(b);
    });
    box.querySelector('.poll-total').textContent = total + (total === 1 ? ' voto' : ' votos') + ' · toca otra vez tu opción para quitar el voto';
}
async function votePoll(msgId, idx) {
    if (!auth.currentUser || parentalLocked) return;
    const msg = allMessages.find(m => m.id === msgId);
    if (!msg || msg.isDeleted || !msg.poll) return;
    const uid = auth.currentUser.uid;
    const current = msg.votes && msg.votes[uid];
    try {
        await db.collection('messages').doc(msgId).update({
            ['votes.' + uid]: current === idx ? firebase.firestore.FieldValue.delete() : idx
        });
    } catch (e) {
        console.error('Error al votar:', e);
    }
}

// ─── Nº10 Reenviar mensajes ───
const forwardModal = document.getElementById('forward-modal');
let forwardingMsg = null;
function openForwardModal(msg) {
    if (!forwardModal) return;
    forwardingMsg = msg;
    document.getElementById('forward-search').value = '';
    renderForwardList('');
    forwardModal.classList.add('active');
}
function renderForwardList(filter) {
    const list = document.getElementById('forward-list');
    list.innerHTML = '';
    const f = String(filter || '').toLowerCase();
    const entities = allGroups.concat(allUsers.filter(u => u.disabled !== true));
    entities.filter(e => !f || String(e.isGroup ? e.name : getDisplayName(e)).toLowerCase().includes(f)).forEach(e => {
        const row = mkEl('div', 'forward-item');
        const img = document.createElement('img');
        img.alt = '';
        img.src = e.isGroup ? 'https://ui-avatars.com/api/?name=' + encodeURIComponent(e.name) + '&background=6366f1&color=fff' : getAvatarUrl(e, 'random', 40);
        row.appendChild(img);
        row.appendChild(mkEl('span', 'forward-name', e.isGroup ? e.name : getDisplayName(e)));
        if (e.isGroup) row.appendChild(mkEl('span', 'forward-tag', 'Grupo'));
        row.addEventListener('click', () => forwardMessageTo(e));
        list.appendChild(row);
    });
    if (!list.firstChild) list.appendChild(mkEl('div', 'forward-empty', 'No hay chats que coincidan.'));
}
async function forwardMessageTo(entity) {
    const msg = forwardingMsg;
    if (!msg || parentalLocked || !auth.currentUser) return;
    const now = new Date();
    const data = {
        senderId: auth.currentUser.uid,
        text: msg.text,
        type: 'text',
        audioOnly: false,
        time: String(now.getHours()).padStart(2, '0') + ':' + String(now.getMinutes()).padStart(2, '0'),
        timestamp: firebase.firestore.FieldValue.serverTimestamp(),
        readBy: [auth.currentUser.uid]
    };
    if (msg.sticker === true && STICKERS.includes(msg.text)) data.sticker = true; else data.forwarded = true;
    if (entity.isGroup) data.groupId = entity.uid; else data.receiverId = entity.uid;
    try {
        await db.collection('messages').add(data);
        forwardModal.classList.remove('active');
        forwardingMsg = null;
        showToast('➡️ Mensaje reenviado a ' + (entity.isGroup ? entity.name : getDisplayName(entity)));
    } catch (e) {
        console.error('Error al reenviar:', e);
        alert('No se pudo reenviar el mensaje: ' + e.message);
    }
}
if (forwardModal) {
    document.getElementById('close-forward-modal').addEventListener('click', () => forwardModal.classList.remove('active'));
    document.getElementById('forward-search').addEventListener('input', (e) => renderForwardList(e.target.value));
}

// ─── Nº7 Confeti (felicidades, cumpleaños...) ───
const CONFETTI_RE = /(felicidades|feliz cumple|cumplea[ñn]os|enhorabuena|felicitaciones|feliz navidad|felices fiestas|feliz a[ñn]o|buenas fiestas)/i;
const confettiSeen = new Set();
function checkConfetti(list) {
    let fire = false;
    const now = Date.now();
    list.forEach(m => {
        if (confettiSeen.has(m.id)) return;
        if (typeof m.scheduledFor === 'number' && m.scheduledFor > now) return; // programado: aún no ha salido
        confettiSeen.add(m.id);
        if (m.isDeleted || m.type !== 'text' || !CONFETTI_RE.test(String(m.text || ''))) return;
        const ts = (m.timestamp && typeof m.timestamp.toMillis === 'function') ? m.timestamp.toMillis() : now;
        if (now - ts < 30000) fire = true;   // solo mensajes recién llegados, no el historial
    });
    if (fire) fireConfetti();
}
function fireConfetti() {
    try { if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) return; } catch (e) { /* sigue */ }
    let layer = document.getElementById('confetti-layer');
    if (!layer) { layer = document.createElement('div'); layer.id = 'confetti-layer'; document.body.appendChild(layer); }
    const colors = ['#42A5F5', '#1E88E5', '#f43f5e', '#facc15', '#22c55e', '#a78bfa', '#fb923c'];
    for (let i = 0; i < 60; i++) {
        const p = document.createElement('span');
        p.className = 'confetti-piece';
        p.style.left = (Math.random() * 100) + 'vw';
        p.style.background = colors[i % colors.length];
        p.style.animationDuration = (2.2 + Math.random() * 1.6).toFixed(2) + 's';
        p.style.animationDelay = (Math.random() * 0.6).toFixed(2) + 's';
        p.style.setProperty('--drift', (Math.random() * 160 - 80).toFixed(0) + 'px');
        p.style.transform = 'rotate(' + Math.round(Math.random() * 360) + 'deg)';
        layer.appendChild(p);
    }
    setTimeout(() => { layer.innerHTML = ''; }, 4500);
}

// ─── Nº12 Aviso de "Sin conexión" ───
(function setupOfflineBanner() {
    let hideTimer = null;
    function getBanner() {
        let b = document.getElementById('offline-banner');
        if (!b) { b = document.createElement('div'); b.id = 'offline-banner'; document.body.appendChild(b); }
        return b;
    }
    function showOffline() {
        const b = getBanner();
        clearTimeout(hideTimer);
        b.className = 'offline';
        b.textContent = '📡 Sin conexión. Reintentando…';
        b.style.display = 'block';
    }
    function showBack() {
        const b = getBanner();
        clearTimeout(hideTimer);
        b.className = 'online';
        b.textContent = '✅ Conexión recuperada';
        b.style.display = 'block';
        hideTimer = setTimeout(() => { b.style.display = 'none'; }, 2500);
    }
    window.addEventListener('offline', showOffline);
    window.addEventListener('online', showBack);
    if (navigator.onLine === false) showOffline();
})();


// ═══════════════════════════════════════════════════════════════════════════
// v3.4.20: borradores, mensajes programados, juegos, cumpleaños y Navidad
// ═══════════════════════════════════════════════════════════════════════════

function pad2(n) { return String(n).padStart(2, '0'); }
function refreshContactsKeepFilter() {
    try {
        const f = document.getElementById('contact-search-input');
        renderContacts(f ? f.value.trim().toLowerCase() : '');
    } catch (e) { /* solo adorno */ }
}

// ───── Borradores: lo que escribes y no envías se guarda por chat ─────
const DRAFTS_PREFIX = 'chatsek-drafts-';
let draftsCache = null;
let draftsOwner = null;
let draftRestoring = false;
let lastActivatedChatUid = null;

function draftsKey() { return DRAFTS_PREFIX + (auth.currentUser ? auth.currentUser.uid : 'anon'); }
function loadDrafts() {
    const k = draftsKey();
    if (draftsCache && draftsOwner === k) return draftsCache;
    draftsOwner = k;
    try {
        const v = JSON.parse(localStorage.getItem(k) || '{}');
        draftsCache = (v && typeof v === 'object' && !Array.isArray(v)) ? v : {};
    } catch (e) { draftsCache = {}; }
    return draftsCache;
}
function persistDrafts() { try { localStorage.setItem(draftsKey(), JSON.stringify(draftsCache || {})); } catch (e) { /* sin almacenamiento */ } }
function getDraft(chatUid) {
    const d = loadDrafts()[chatUid];
    return (typeof d === 'string' && d.trim()) ? d : '';
}
function setDraft(chatUid, text) {
    const d = loadDrafts();
    if (text && text.trim()) d[chatUid] = String(text).slice(0, 5000); else delete d[chatUid];
    persistDrafts();
}
messageInput.addEventListener('input', () => {
    if (!activeChatUser || editingMessageId || draftRestoring) return;
    setDraft(activeChatUser.uid, messageInput.value);
});

// Se llama cada vez que se abre un chat (desde la lista o desde otro sitio)
function onChatActivated(entity) {
    if (!entity) return;
    const prevUid = lastActivatedChatUid;
    lastActivatedChatUid = entity.uid;
    if (prevUid !== entity.uid && !editingMessageId) {
        draftRestoring = true;
        try {
            messageInput.value = getDraft(entity.uid);
            messageInput.dispatchEvent(new Event('input'));
        } finally { draftRestoring = false; }
    }
    updatePlusMenu();
    if (prevUid && prevUid !== entity.uid && getDraft(prevUid)) refreshContactsKeepFilter();
}

// ───── Menú "+" (juegos y mensajes programados) ─────
const plusBtn = document.getElementById('plus-btn');
const plusMenu = document.getElementById('plus-menu');
function updatePlusMenu() {
    const g = document.getElementById('plus-game');
    if (g) g.style.display = activeChatUser ? '' : 'none'; // contra la IA se puede jugar en cualquier chat
}
function closePlusMenu() { if (plusMenu) plusMenu.classList.remove('active'); }
if (plusBtn && plusMenu) {
    plusBtn.addEventListener('click', (e) => { e.stopPropagation(); updatePlusMenu(); plusMenu.classList.toggle('active'); });
    plusMenu.addEventListener('click', (e) => e.stopPropagation());
    document.addEventListener('click', closePlusMenu);
}

// ───── Mensajes programados ─────
const SCHEDULE_MAX_DAYS = 30;
const SCHEDULE_MAX_PENDING = 10;
const scheduleModal = document.getElementById('schedule-modal');
let scheduleTarget = 0;

function formatWhen(ms) {
    const d = new Date(ms), now = new Date();
    const hhmm = pad2(d.getHours()) + ':' + pad2(d.getMinutes());
    const dayStart = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
    const diffDays = Math.round((dayStart(d) - dayStart(now)) / 86400000);
    if (diffDays === 0) return 'hoy a las ' + hhmm;
    if (diffDays === 1) return 'mañana a las ' + hhmm;
    return DAY_NAMES[d.getDay()].toLowerCase() + ' ' + d.getDate() + ' ' + MONTH_SHORT[d.getMonth()] + ' a las ' + hhmm;
}
function toLocalInputValue(ms) {
    const d = new Date(ms);
    return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + 'T' + pad2(d.getHours()) + ':' + pad2(d.getMinutes());
}
function scheduleQuickOptions(nowMs) {
    const now = new Date(nowMs);
    const at = (dayOffset, h, m) => new Date(now.getFullYear(), now.getMonth(), now.getDate() + dayOffset, h, m, 0, 0).getTime();
    const inOneHour = new Date(nowMs + 3600000);
    const opts = [{ label: 'Dentro de 1 hora (' + pad2(inOneHour.getHours()) + ':' + pad2(inOneHour.getMinutes()) + ')', ms: nowMs + 3600000 }];
    if (at(0, 20, 0) > nowMs + 300000) opts.push({ label: 'Esta noche (20:00)', ms: at(0, 20, 0) });
    opts.push({ label: 'Mañana (08:00)', ms: at(1, 8, 0) });
    opts.push({ label: 'Mañana (16:00)', ms: at(1, 16, 0) });
    return opts;
}
function countPendingScheduled() {
    const me = auth.currentUser && auth.currentUser.uid;
    const n = Date.now();
    return allMessages.filter(m => m.senderId === me && typeof m.scheduledFor === 'number' && m.scheduledFor > n && !m.isDeleted).length;
}
function openScheduleModal() {
    closePlusMenu();
    if (!activeChatUser || !scheduleModal) return;
    if (editingMessageId) { showToast('Termina de editar el mensaje primero', 3000); return; }
    const text = messageInput.value.trim();
    if (!text) { showToast('✍️ Escribe primero el mensaje y luego pulsa ⏰ Programar', 3500); messageInput.focus(); return; }
    scheduleTarget = 0;
    document.getElementById('schedule-preview').textContent = text.length > 140 ? text.slice(0, 140) + '…' : text;
    document.getElementById('schedule-msg').textContent = '';
    const box = document.getElementById('schedule-options');
    box.innerHTML = '';
    scheduleQuickOptions(Date.now()).forEach(o => {
        const b = mkEl('button', 'schedule-chip', o.label);
        b.type = 'button';
        b.dataset.ms = String(o.ms);
        b.addEventListener('click', () => {
            scheduleTarget = o.ms;
            box.querySelectorAll('.schedule-chip').forEach(x => x.classList.toggle('selected', x === b));
            document.getElementById('schedule-custom').value = '';
        });
        box.appendChild(b);
    });
    const custom = document.getElementById('schedule-custom');
    custom.value = '';
    custom.min = toLocalInputValue(Date.now() + 60000);
    custom.max = toLocalInputValue(Date.now() + SCHEDULE_MAX_DAYS * 86400000);
    scheduleModal.classList.add('active');
}
async function confirmSchedule() {
    const msgEl = document.getElementById('schedule-msg');
    const custom = document.getElementById('schedule-custom');
    let ms = scheduleTarget;
    if (custom.value) ms = new Date(custom.value).getTime();
    const now = Date.now();
    if (!ms || isNaN(ms)) { msgEl.textContent = 'Elige cuándo se enviará.'; return; }
    if (ms < now + 60000) { msgEl.textContent = 'Elige una hora que aún no haya pasado (al menos 1 minuto desde ahora).'; return; }
    if (ms > now + SCHEDULE_MAX_DAYS * 86400000) { msgEl.textContent = 'Solo se puede programar hasta dentro de ' + SCHEDULE_MAX_DAYS + ' días.'; return; }
    if (countPendingScheduled() >= SCHEDULE_MAX_PENDING) { msgEl.textContent = 'Ya tienes ' + SCHEDULE_MAX_PENDING + ' mensajes programados. Espera a que salgan o cancela alguno.'; return; }
    const d = new Date(ms);
    scheduleModal.classList.remove('active');
    await sendMessage(null, 'text', false, {
        scheduledFor: ms,
        timestamp: firebase.firestore.Timestamp.fromMillis(ms),
        time: pad2(d.getHours()) + ':' + pad2(d.getMinutes())
    });
    if (messageInput.value.trim() === '') showToast('⏰ Mensaje programado para ' + formatWhen(ms), 4000);
}
window.cancelScheduled = async function (msgId) {
    if (!confirm('¿Cancelar este mensaje programado? No se enviará.')) return;
    try { await db.collection('messages').doc(msgId).update({ isDeleted: true, text: '' }); showToast('Mensaje programado cancelado', 2500); }
    catch (e) { console.error('Error al cancelar:', e); showToast('No se pudo cancelar. Inténtalo otra vez.', 3000); }
};
function appendScheduledTag(el, msg, isMine) {
    if (!isMine || msg.isDeleted || typeof msg.scheduledFor !== 'number' || msg.scheduledFor <= Date.now()) return;
    const tag = mkEl('div', 'sched-tag');
    tag.appendChild(mkEl('span', '', '⏰ Se enviará ' + formatWhen(msg.scheduledFor)));
    const b = mkEl('button', 'sched-cancel', 'Cancelar');
    b.type = 'button';
    b.addEventListener('click', (e) => { e.stopPropagation(); window.cancelScheduled(msg.id); });
    tag.appendChild(b);
    el.insertBefore(tag, el.firstChild);
}
(function setupScheduleUi() {
    const b = document.getElementById('plus-schedule');
    if (b) b.addEventListener('click', openScheduleModal);
    const close = document.getElementById('close-schedule-modal');
    if (close) close.addEventListener('click', () => scheduleModal.classList.remove('active'));
    const ok = document.getElementById('schedule-confirm');
    if (ok) ok.addEventListener('click', confirmSchedule);
    const custom = document.getElementById('schedule-custom');
    if (custom) custom.addEventListener('input', () => {
        if (custom.value) document.querySelectorAll('#schedule-options .schedule-chip').forEach(x => x.classList.remove('selected'));
    });
    if (scheduleModal) scheduleModal.addEventListener('click', (e) => { if (e.target === scheduleModal) scheduleModal.classList.remove('active'); });
})();

// ───── Juegos: tres en raya y piedra, papel o tijera ─────
const gameModal = document.getElementById('game-modal');
const gameStatusSeen = new Map();
const TTT_LINES = [[0, 1, 2], [3, 4, 5], [6, 7, 8], [0, 3, 6], [1, 4, 7], [2, 5, 8], [0, 4, 8], [2, 4, 6]];
const RPS_ICONS = { r: '✊', p: '✋', s: '✌️' };
const RPS_NAMES = { r: 'Piedra', p: 'Papel', s: 'Tijera' };

function nameOfUid(uid) {
    if (auth.currentUser && uid === auth.currentUser.uid) return 'Tú';
    const u = getUserById(uid);
    return u ? getDisplayName(u) : 'Tu amigo';
}
function tttWinner(board) {
    for (const [a, b, c] of TTT_LINES) {
        if (board[a] !== '-' && board[a] === board[b] && board[a] === board[c]) return board[a];
    }
    return null;
}
function rpsOutcome(pa, pb) {
    if (pa === pb) return 'draw';
    return ((pa === 'r' && pb === 's') || (pa === 's' && pb === 'p') || (pa === 'p' && pb === 'r')) ? 'a' : 'b';
}
async function createGame(kind, opts) {
    if (GAME_NEW_KINDS.includes(kind)) return createGameExtra(kind, opts || {});
    if (!activeChatUser || activeChatUser.isGroup || activeChatUser.isSelfNotes || !auth.currentUser) return;
    const me = auth.currentUser.uid, other = activeChatUser.uid;
    let game, text;
    if (kind === 'ttt') {
        game = { kind: 'ttt', board: '---------', x: me, o: other, turn: me, status: 'playing', winner: '' };
        text = '🎮 Tres en raya';
    } else {
        game = { kind: 'rps', a: me, b: other, picks: {}, status: 'playing' };
        text = '🎮 Piedra, papel o tijera';
    }
    if (gameModal) gameModal.classList.remove('active');
    recordPlayed(kind);
    await sendMessage(text, 'game', false, { game: game });
}
async function playTtt(msgId, idx) {
    const m = allMessages.find(x => x.id === msgId);
    if (!m || !m.game || m.game.kind !== 'ttt' || !auth.currentUser) return;
    const g = m.game, me = auth.currentUser.uid;
    if (g.status !== 'playing' || g.turn !== me || g.board[idx] !== '-') return;
    const mark = g.x === me ? 'x' : 'o';
    const board = g.board.slice(0, idx) + mark + g.board.slice(idx + 1);
    const next = Object.assign({}, g, { board: board, turn: g.turn === g.x ? g.o : g.x });
    if (tttWinner(board)) { next.status = 'won'; next.winner = me; }
    else if (board.indexOf('-') === -1) { next.status = 'draw'; next.winner = ''; }
    try { await db.collection('messages').doc(msgId).update({ game: next }); recordPlayed(next && next.kind); }
    catch (e) { console.error('Error en el juego:', e); showToast('No se pudo jugar. Inténtalo otra vez.', 3000); }
}
async function playRps(msgId, choice) {
    const m = allMessages.find(x => x.id === msgId);
    if (!m || !m.game || m.game.kind !== 'rps' || !auth.currentUser || !RPS_ICONS[choice]) return;
    const me = auth.currentUser.uid, g = m.game;
    if ((me !== g.a && me !== g.b) || (g.picks && g.picks[me])) return;
    try { await db.collection('messages').doc(msgId).update({ ['game.picks.' + me]: choice }); }
    catch (e) { console.error('Error en el juego:', e); showToast('No se pudo jugar. Inténtalo otra vez.', 3000); }
}
async function gameRematch(msg) {
    const g = msg.game;
    if (!g || !activeChatUser) return;
    closeGameFull();
    if (GAME_NEW_KINDS.includes(g.kind)) return gameRematchExtra(msg);
    if (g.kind === 'ttt') {
        await sendMessage('🎮 Tres en raya', 'game', false, { game: { kind: 'ttt', board: '---------', x: g.o, o: g.x, turn: g.o, status: 'playing', winner: '' } });
    } else {
        await sendMessage('🎮 Piedra, papel o tijera', 'game', false, { game: { kind: 'rps', a: g.b, b: g.a, picks: {}, status: 'playing' } });
    }
}
// Confeti solo si VES cómo ganas (no con partidas viejas del historial)
function trackGameResult(msg, state, winnerUid) {
    const prev = gameStatusSeen.get(msg.id);
    gameStatusSeen.set(msg.id, state);
    if (prev === 'playing' && state === 'finished' && winnerUid && auth.currentUser && winnerUid === auth.currentUser.uid) { fireConfetti(); recordWin(msg.game && msg.game.kind); }
}
function buildGameBox(box, msg) {
    buildGameBoxInner(box, msg);
    if (box.dataset.full !== '1' && msg.game) {
        const b = mkEl('button', 'game-expand', '⛶ Pantalla completa'); b.type = 'button';
        b.addEventListener('click', (e) => { e.stopPropagation(); openGameFull(msg.id); });
        box.appendChild(b);
    }
}
function buildGameBoxInner(box, msg) {
    const g = msg.game, me = auth.currentUser.uid;
    box.innerHTML = '';
    box.classList.add('game-box');
    if (g && GAME_NEW_KINDS.includes(g.kind)) { buildGameBoxExtra(box, msg); return; }
    if (!g || (g.kind !== 'ttt' && g.kind !== 'rps')) { box.textContent = '🎮 Juego'; return; }

    if (g.kind === 'ttt') {
        box.appendChild(mkEl('div', 'game-title', '❌⭕ Tres en raya'));
        box.appendChild(mkEl('div', 'game-players', nameOfUid(g.x) + ' = ✕  ·  ' + nameOfUid(g.o) + ' = ○'));
        const grid = mkEl('div', 'ttt-grid');
        const canPlay = g.status === 'playing' && g.turn === me;
        for (let i = 0; i < 9; i++) {
            const c = g.board[i];
            const cell = mkEl('button', 'ttt-cell' + (c === 'x' ? ' x' : c === 'o' ? ' o' : ''), c === 'x' ? '✕' : c === 'o' ? '○' : '');
            cell.type = 'button';
            cell.setAttribute('aria-label', 'Casilla ' + (i + 1));
            cell.disabled = !(canPlay && c === '-');
            cell.addEventListener('click', (e) => { e.stopPropagation(); playTtt(msg.id, i); });
            grid.appendChild(cell);
        }
        box.appendChild(grid);
        let status;
        if (g.status === 'playing') status = g.turn === me ? '👉 Te toca' : '⏳ Turno de ' + nameOfUid(g.turn);
        else if (g.status === 'draw') status = '🤝 Empate';
        else status = g.winner === me ? '🎉 ¡Ganaste!' : '😅 Ganó ' + nameOfUid(g.winner);
        box.appendChild(mkEl('div', 'game-status', status));
        trackGameResult(msg, g.status === 'playing' ? 'playing' : 'finished', g.status === 'won' ? g.winner : '');
        if (g.status !== 'playing') {
            const r = mkEl('button', 'game-rematch', '🔁 Revancha'); r.type = 'button';
            r.addEventListener('click', (e) => { e.stopPropagation(); gameRematch(msg); });
            box.appendChild(r);
        }
        return;
    }

    // Piedra, papel o tijera
    box.appendChild(mkEl('div', 'game-title', '✊✋✌️ Piedra, papel o tijera'));
    box.appendChild(mkEl('div', 'game-players', nameOfUid(g.a) + '  vs  ' + nameOfUid(g.b)));
    const picks = g.picks || {};
    const pa = picks[g.a], pb = picks[g.b];
    const iAmPlayer = me === g.a || me === g.b;
    if (pa && pb) {
        const row = mkEl('div', 'rps-reveal');
        [[g.a, pa], [g.b, pb]].forEach(([u, p]) => {
            const side = mkEl('div', 'rps-side');
            side.appendChild(mkEl('div', 'rps-icon', RPS_ICONS[p] || '❔'));
            side.appendChild(mkEl('div', 'rps-who', nameOfUid(u)));
            row.appendChild(side);
        });
        box.appendChild(row);
        const out = rpsOutcome(pa, pb);
        const winnerUid = out === 'a' ? g.a : out === 'b' ? g.b : '';
        box.appendChild(mkEl('div', 'game-status', out === 'draw' ? '🤝 Empate' : (winnerUid === me ? '🎉 ¡Ganaste!' : '😅 Ganó ' + nameOfUid(winnerUid))));
        trackGameResult(msg, 'finished', winnerUid);
        const r = mkEl('button', 'game-rematch', '🔁 Revancha'); r.type = 'button';
        r.addEventListener('click', (e) => { e.stopPropagation(); gameRematch(msg); });
        box.appendChild(r);
        return;
    }
    trackGameResult(msg, 'playing', '');
    if (iAmPlayer && !picks[me]) {
        const row = mkEl('div', 'rps-choices');
        ['r', 'p', 's'].forEach(k => {
            const b = mkEl('button', 'rps-btn', RPS_ICONS[k]);
            b.type = 'button'; b.title = RPS_NAMES[k];
            b.addEventListener('click', (e) => { e.stopPropagation(); playRps(msg.id, k); });
            row.appendChild(b);
        });
        box.appendChild(row);
        box.appendChild(mkEl('div', 'game-status', '👉 Elige: ¡no se lo digas a nadie!'));
    } else {
        const other = me === g.a ? g.b : g.a;
        box.appendChild(mkEl('div', 'game-status', iAmPlayer ? ('Elegiste ' + (RPS_ICONS[picks[me]] || '') + '. ⏳ Esperando a ' + nameOfUid(other) + '…') : '⏳ Esperando a los jugadores…'));
    }
}
// ───── Cumpleaños ─────
const BIRTHDAY_MONTHS = ['enero', 'febrero', 'marzo', 'abril', 'mayo', 'junio', 'julio', 'agosto', 'septiembre', 'octubre', 'noviembre', 'diciembre'];
function isLeapYear(y) { return (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0; }
function daysInMonthForBirthday(month) { return [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1]; }
function validBirthday(md) {
    const m = /^(\d\d)-(\d\d)$/.exec(String(md || ''));
    if (!m) return false;
    const mo = Number(m[1]), da = Number(m[2]);
    return mo >= 1 && mo <= 12 && da >= 1 && da <= daysInMonthForBirthday(mo);
}
function birthdayDateInYear(md, year) {
    let mo = Number(md.slice(0, 2)), da = Number(md.slice(3, 5));
    if (mo === 2 && da === 29 && !isLeapYear(year)) da = 28;
    return new Date(year, mo - 1, da);
}
function daysUntilBirthday(md, now) {
    if (!validBirthday(md)) return -1;
    now = now || new Date();
    const today = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
    let next = birthdayDateInYear(md, now.getFullYear()).getTime();
    if (next < today) next = birthdayDateInYear(md, now.getFullYear() + 1).getTime();
    return Math.round((next - today) / 86400000);
}
function isBirthdayToday(u, now) { return !!u && daysUntilBirthday(u.birthday, now) === 0; }

function renderBirthdayBanner() {
    const list = document.getElementById('contact-list');
    if (!list || !list.parentNode) return;
    let box = document.getElementById('birthday-banner');
    if (!box) { box = document.createElement('div'); box.id = 'birthday-banner'; list.parentNode.insertBefore(box, list); }
    box.innerHTML = '';
    if (!auth.currentUser || !currentUserData) { box.style.display = 'none'; return; }
    const people = [currentUserData].concat(allUsers.filter(u => u.uid !== currentUserData.uid));
    const rows = [];
    people.forEach(u => {
        const d = daysUntilBirthday(u.birthday);
        if (d >= 0 && d <= 3) rows.push({ u: u, d: d });
    });
    rows.sort((a, b) => a.d - b.d);
    if (!rows.length) { box.style.display = 'none'; return; }
    box.style.display = 'flex';
    rows.forEach(({ u, d }) => {
        const mine = u.uid === currentUserData.uid;
        const row = mkEl('div', 'bday-row' + (d === 0 ? ' today' : ''));
        const name = mine ? 'ti' : getDisplayName(u);
        let text;
        if (d === 0) text = mine ? '🎂 ¡Hoy es tu cumpleaños! 🎉' : '🎂 Hoy cumple ' + name;
        else text = '📅 ' + (mine ? 'Tu cumpleaños' : 'Cumple ' + name) + (d === 1 ? ' es mañana' : ' es en ' + d + ' días');
        row.appendChild(mkEl('span', 'bday-text', text));
        if (d === 0 && !mine) {
            const b = mkEl('button', 'bday-btn', '🎉 Felicitar');
            b.type = 'button';
            b.addEventListener('click', () => congratulate(u.uid));
            row.appendChild(b);
        }
        box.appendChild(row);
    });
}
function congratulate(uid) {
    const u = allUsers.find(x => x.uid === uid);
    if (!u) return;
    openChatWith(u);
    if (!messageInput.value.trim()) {
        messageInput.value = '¡Feliz cumpleaños! 🎂🎉';
        messageInput.dispatchEvent(new Event('input'));
    }
    messageInput.focus();
}
function checkMyBirthday() {
    try {
        if (!currentUserData || !auth.currentUser || !isBirthdayToday(currentUserData)) return;
        const key = 'chatsek-bday-seen-' + auth.currentUser.uid;
        const today = dateKey();
        if (localStorage.getItem(key) === today) return;
        try { localStorage.setItem(key, today); } catch (e) { /* sin almacenamiento */ }
        let ov = document.getElementById('birthday-overlay');
        if (!ov) {
            ov = document.createElement('div');
            ov.id = 'birthday-overlay';
            ov.innerHTML = '<div class="bday-card"><div class="bday-cake">🎂</div><h2 class="bday-title"></h2><p>¡Todos tus amigos te desean un día genial!</p><button type="button" class="btn-login bday-close">¡Gracias! 🎉</button></div>';
            document.body.appendChild(ov);
            ov.querySelector('.bday-close').addEventListener('click', () => { ov.style.display = 'none'; });
        }
        ov.querySelector('.bday-title').textContent = '¡Feliz cumpleaños, ' + getDisplayName(currentUserData) + '!';
        ov.style.display = 'flex';
        fireConfetti();
        setTimeout(fireConfetti, 1800);
    } catch (e) { console.warn('Cumpleaños:', e.message); }
}
(function setupBirthdayFields() {
    const dd = document.getElementById('birthday-day'), mm = document.getElementById('birthday-month');
    if (!dd || !mm) return;
    for (let i = 1; i <= 31; i++) { const o = document.createElement('option'); o.value = pad2(i); o.textContent = String(i); dd.appendChild(o); }
    BIRTHDAY_MONTHS.forEach((n, i) => { const o = document.createElement('option'); o.value = pad2(i + 1); o.textContent = n; mm.appendChild(o); });
})();
function fillBirthdayFields() {
    const dd = document.getElementById('birthday-day'), mm = document.getElementById('birthday-month');
    if (!dd || !mm) return;
    const b = currentUserData && currentUserData.birthday;
    if (validBirthday(b)) { mm.value = b.slice(0, 2); dd.value = b.slice(3, 5); } else { mm.value = ''; dd.value = ''; }
}
// Devuelve '' (sin cumpleaños), 'MM-DD' o null si lo elegido no es válido
function readBirthdayFields() {
    const dd = document.getElementById('birthday-day'), mm = document.getElementById('birthday-month');
    if (!dd || !mm) return '';
    if (!dd.value && !mm.value) return '';
    if (!dd.value || !mm.value) return null;
    const md = mm.value + '-' + dd.value;
    return validBirthday(md) ? md : null;
}

// ───── Navidad: nieve, adornos y cuenta atrás ─────
function isChristmasSeason(d) {
    d = d || new Date();
    return d.getMonth() === 11 || (d.getMonth() === 0 && d.getDate() <= 6);
}
const SNOW_KEY = 'chatsek-snow';
function snowEnabled() { try { return localStorage.getItem(SNOW_KEY) !== 'off'; } catch (e) { return true; } }
function setSnowEnabled(on) { try { localStorage.setItem(SNOW_KEY, on ? 'on' : 'off'); } catch (e) { /* sin almacenamiento */ } }
function seasonNoteText(d) {
    d = d || new Date();
    if (d.getMonth() === 11 && d.getDate() < 25) {
        const left = 25 - d.getDate();
        return '🎄 ' + (left === 1 ? 'Mañana es Navidad' : 'Faltan ' + left + ' días para Navidad');
    }
    if (d.getMonth() === 11 && d.getDate() === 25) return '🎅 ¡Feliz Navidad!';
    if (isChristmasSeason(d)) return '🎁 ¡Felices fiestas!';
    return '';
}
function renderSnow() {
    let layer = document.getElementById('snow-layer');
    const wanted = isChristmasSeason() && snowEnabled();
    let reduced = false;
    try { reduced = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches); } catch (e) { /* sigue */ }
    if (!wanted || reduced) { if (layer) layer.remove(); return; }
    if (layer) return;
    layer = document.createElement('div');
    layer.id = 'snow-layer';
    layer.setAttribute('aria-hidden', 'true');
    for (let i = 0; i < 32; i++) {
        const f = document.createElement('span');
        f.className = 'snowflake';
        f.textContent = i % 3 === 0 ? '❄' : '•';
        f.style.left = (Math.random() * 100).toFixed(1) + 'vw';
        f.style.fontSize = (8 + Math.random() * 12).toFixed(0) + 'px';
        f.style.animationDuration = (9 + Math.random() * 10).toFixed(1) + 's';
        f.style.animationDelay = (-Math.random() * 16).toFixed(1) + 's';
        f.style.setProperty('--sway', (Math.random() * 60 - 30).toFixed(0) + 'px');
        f.style.opacity = (0.5 + Math.random() * 0.5).toFixed(2);
        layer.appendChild(f);
    }
    document.body.appendChild(layer);
}
function initSeason() {
    const on = isChristmasSeason();
    if (on) document.documentElement.setAttribute('data-season', 'xmas'); else document.documentElement.removeAttribute('data-season');
    const note = document.getElementById('season-note');
    if (note) note.textContent = seasonNoteText();
    renderSnow();
    const t = document.getElementById('snow-toggle');
    if (t) t.checked = snowEnabled();
    const row = document.getElementById('snow-setting');
    if (row) row.style.display = on ? '' : 'none';
}
(function setupSnowToggle() {
    const t = document.getElementById('snow-toggle');
    if (t) t.addEventListener('change', () => { setSnowEnabled(t.checked); renderSnow(); });
    initSeason();
})();


// ═══════════════════════════════════════════════════════════════════════════
// v3.4.24: más juegos (4 en raya, ahorcado, adivina el número, trivial),
// "enviar o jugar contra la IA" y el chat "Notas para mí"
// ═══════════════════════════════════════════════════════════════════════════

// ───── Notas para mí ─────
const NOTES_AVATAR = 'data:image/svg+xml;utf8,' + encodeURIComponent("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><rect width='100' height='100' rx='22' fill='#fcd34d'/><text x='50' y='68' font-size='54' text-anchor='middle'>📝</text></svg>");
function selfNotesEntity() {
    if (!auth.currentUser || !currentUserData) return null;
    return { uid: auth.currentUser.uid, name: 'Notas para mí', alias: '', role: '', isSelfNotes: true };
}
function notifySelfReminder(m) {
    const t = String(m.text || '').slice(0, 90);
    showToast('⏰ Recordatorio: ' + t, 7000);
    try { playNotificationSound(true); } catch (e) { }
    try {
        if ('Notification' in window && Notification.permission === 'granted') new Notification('⏰ Recordatorio', { body: t });
    } catch (e) { /* no crítico */ }
}

// ───── Juegos: lista, elección "enviar / contra la IA" ─────
const GAME_LIST = [
    { kind: 'ttt', icon: '❌⭕', name: 'Tres en raya' },
    { kind: 'c4', icon: '🔴🟡', name: 'Cuatro en raya' },
    { kind: 'rps', icon: '✊✋✌️', name: 'Piedra, papel o tijera' },
    { kind: 'hang', icon: '🔤', name: 'Ahorcado' },
    { kind: 'guess', icon: '🔢', name: 'Adivina el número' },
    { kind: 'quiz', icon: '🧠', name: 'Trivial' }
];
const GAME_NEW_KINDS = ['c4', 'hang', 'guess', 'quiz'];
const gameMenu = { step: 'list', kind: null, error: '', cat: '', word: '' };
function gameInfo(kind) { return GAME_LIST.find(g => g.kind === kind) || { icon: '🎮', name: 'Juego' }; }
function closeGameMenu() { if (gameModal) gameModal.classList.remove('active'); }
function canSendGame() { return !!(activeChatUser && !activeChatUser.isGroup && !activeChatUser.isSelfNotes); }

function renderGameMenu() {
    if (!gameModal) return;
    const body = gameModal.querySelector('.modal-body');
    const title = gameModal.querySelector('.modal-header h2');
    if (!body || !title) return;
    body.innerHTML = '';
    if (gameMenu.step === 'setup' && gameMenu.kind === 'draw') { renderDrawSetup(body, title); return; }
    if (gameMenu.step === 'setup' && gameMenu.kind === 'coin') { renderCoinSetup(body, title); return; }
    if (gameMenu.step === 'setup' && gameMenu.kind === 'pn') { renderPnSetup(body, title); return; }
    if (gameMenu.step === 'list') {
        title.textContent = '🎮 ¿A qué jugamos?';
        const box = mkEl('div', 'game-choices');
        GAME_LIST.forEach(g => {
            const b = mkEl('button', 'game-choice'); b.type = 'button'; b.dataset.kind = g.kind;
            b.appendChild(mkEl('span', 'gc-icon', g.icon));
            b.appendChild(document.createTextNode(' ' + g.name));
            b.addEventListener('click', () => { if (g.soloOnly) { closeGameMenu(); openLocalGame(g.kind); return; } gameMenu.step = 'mode'; gameMenu.kind = g.kind; gameMenu.error = ''; renderGameMenu(); });
            box.appendChild(b);
        });
        body.appendChild(box);
        return;
    }
    const info = gameInfo(gameMenu.kind);
    title.textContent = info.icon + ' ' + info.name;
    const box = mkEl('div', 'game-choices');
    if (gameMenu.step === 'mode') {
        if (canSendGame()) {
            const s = mkEl('button', 'game-choice game-mode-send'); s.type = 'button';
            s.appendChild(mkEl('span', 'gc-icon', '💬'));
            s.appendChild(document.createTextNode(' Enviar a ' + getDisplayName(activeChatUser)));
            s.addEventListener('click', () => {
                if (gameMenu.kind === 'hang' || gameMenu.kind === 'guess' || gameMenu.kind === 'draw' || SETUP427.indexOf(gameMenu.kind) !== -1) { gameMenu.step = 'setup'; gameMenu.error = ''; renderGameMenu(); }
                else { createGame(gameMenu.kind); }
            });
            box.appendChild(s);
        } else {
            box.appendChild(mkEl('div', 'game-mode-note', info.noAi ? 'Este juego es para jugar con un amigo: abre su chat privado.' : (info.solo ? 'En este chat solo puedes jugar solo (para jugar con un amigo, abre su chat privado).' : 'En este chat solo se puede jugar contra la IA (para jugar con un amigo, abre su chat privado).')));
        }
        if (!info.noAi) {
            const ai = mkEl('button', 'game-choice game-mode-ai'); ai.type = 'button';
            ai.appendChild(mkEl('span', 'gc-icon', info.solo ? '🎯' : '🤖'));
            ai.appendChild(document.createTextNode(info.solo ? ' Jugar solo' : ' Jugar contra la IA'));
            ai.addEventListener('click', () => { closeGameMenu(); openLocalGame(gameMenu.kind); });
            box.appendChild(ai);
        }
    } else if (gameMenu.step === 'setup') {
        const isHang = gameMenu.kind === 'hang';
        box.appendChild(mkEl('div', 'game-mode-note', isHang
            ? 'Escribe la palabra secreta (solo letras, de 3 a 20). ' + getDisplayName(activeChatUser) + ' tendrá que adivinarla.'
            : 'Piensa un número del 1 al 100. ' + getDisplayName(activeChatUser) + ' tendrá que adivinarlo.'));
        const inp = mkEl('input'); inp.id = 'game-setup-input'; inp.autocomplete = 'off';
        if (isHang) { inp.type = 'text'; inp.maxLength = 20; inp.placeholder = 'Palabra secreta…'; inp.value = gameMenu.word || ''; inp.addEventListener('input', () => { gameMenu.word = inp.value; }); }
        else { inp.type = 'number'; inp.min = '1'; inp.max = '100'; inp.placeholder = 'Número (1-100)'; }
        box.appendChild(inp);
        if (isHang) {
            box.appendChild(mkEl('div', 'game-mode-note', '📂 Categoría (ayuda a adivinar):'));
            const cg = mkEl('div', 'hang-cat-grid');
            HANG_CATS.forEach(c => {
                const cb = mkEl('button', 'hang-cat-opt' + (gameMenu.cat === c.id ? ' selected' : ''), c.icon + ' ' + c.name);
                cb.type = 'button'; cb.dataset.cat = c.id;
                cb.addEventListener('click', () => { gameMenu.cat = c.id; gameMenu.error = ''; renderGameMenu(); });
                cg.appendChild(cb);
            });
            box.appendChild(cg);
        }
        box.appendChild(mkEl('div', 'game-setup-error', gameMenu.error));
        const ok = mkEl('button', 'btn-login'); ok.type = 'button'; ok.textContent = 'Enviar juego';
        ok.addEventListener('click', () => submitGameSetup(inp.value));
        inp.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); submitGameSetup(inp.value); } });
        box.appendChild(ok);
        setTimeout(() => inp.focus(), 50);
    }
    const back = mkEl('button', 'game-back'); back.type = 'button'; back.textContent = '← Atrás';
    back.addEventListener('click', () => { gameMenu.step = gameMenu.step === 'setup' ? 'mode' : 'list'; gameMenu.error = ''; renderGameMenu(); });
    box.appendChild(back);
    body.appendChild(box);
}
function openGameMenu(kind) {
    gameMenu.step = kind ? 'mode' : 'list'; gameMenu.kind = kind || null; gameMenu.error = ''; gameMenu.cat = ''; gameMenu.word = ''; gameMenu.drawChoices = null;
    renderGameMenu();
    if (gameModal) gameModal.classList.add('active');
}
function normalizeHangWord(raw) {
    return String(raw || '').toUpperCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/\s+/g, '');
}
function submitGameSetup(raw) {
    if (gameMenu.kind === 'hang') {
        const w = normalizeHangWord(raw);
        if (!/^[A-Z]{3,20}$/.test(w)) { gameMenu.error = 'Usa solo letras (de 3 a 20), sin números ni símbolos.'; renderGameMenu(); return; }
        if (hasProfanity(String(raw))) { gameMenu.error = 'Esa palabra no está permitida. Elige otra.'; renderGameMenu(); return; }
        if (!hangCat(gameMenu.cat)) { gameMenu.error = '¡Selecciona categoría!'; renderGameMenu(); return; }
        createGame('hang', { word: w, cat: gameMenu.cat });
    } else {
        const n = Number(raw);
        if (raw === '' || !Number.isInteger(n) || n < 1 || n > 100) { gameMenu.error = 'Escribe un número entero del 1 al 100.'; renderGameMenu(); return; }
        createGame('guess', { secret: n });
    }
}

// ───── Datos de los juegos ─────
const HANG_CATS = [
    { id: 'animales', icon: '🐶', name: 'Animales', words: ['GATO', 'PERRO', 'ELEFANTE', 'JIRAFA', 'MARIPOSA', 'TIBURON', 'DELFIN', 'PINGUINO', 'CANGURO', 'CABALLO', 'TORTUGA', 'LEON', 'CEBRA', 'HIPOPOTAMO', 'COCODRILO', 'GALLINA', 'CONEJO', 'MONO'] },
    { id: 'comida', icon: '🍫', name: 'Comida y chuches', words: ['CHOCOLATE', 'PLATANO', 'NARANJA', 'HELADO', 'PIZZA', 'BOCADILLO', 'GALLETA', 'TORTILLA', 'PALOMITAS', 'HAMBURGUESA', 'CARAMELO', 'MANZANA', 'FRESA', 'PATATAS', 'GOMINOLAS', 'PIRULETA', 'ESPAGUETIS', 'SANDIA'] },
    { id: 'colores', icon: '🎨', name: 'Colores y formas', words: ['ROJO', 'AZUL', 'VERDE', 'AMARILLO', 'MORADO', 'ROSA', 'NEGRO', 'BLANCO', 'CIRCULO', 'CUADRADO', 'TRIANGULO', 'RECTANGULO', 'ESTRELLA', 'CORAZON', 'OVALO', 'ROMBO', 'GRIS', 'MARRON'] },
    { id: 'ropa', icon: '👕', name: 'Ropa y accesorios', words: ['CAMISETA', 'MOCHILA', 'ZAPATILLAS', 'PANTALON', 'GORRA', 'BUFANDA', 'GUANTES', 'CALCETINES', 'SUDADERA', 'CHAQUETA', 'RELOJ', 'GAFAS', 'CINTURON', 'ABRIGO', 'BANADOR', 'PIJAMA', 'FALDA', 'BOTAS'] },
    { id: 'casa', icon: '🏠', name: 'La casa', words: ['SOFA', 'CAMA', 'NEVERA', 'COCINA', 'BANO', 'TELEVISION', 'ARMARIO', 'VENTANA', 'PUERTA', 'ESCALERAS', 'LAMPARA', 'ALFOMBRA', 'MESA', 'SILLA', 'JARDIN', 'GARAJE', 'TERRAZA', 'ESPEJO'] },
    { id: 'videojuegos', icon: '🎮', name: 'Videojuegos', words: ['MINECRAFT', 'FORTNITE', 'ROBLOX', 'MARIO', 'ZELDA', 'POKEMON', 'PACMAN', 'TETRIS', 'SONIC', 'CREEPER', 'MANDO', 'CONSOLA', 'PERSONAJE', 'NIVEL', 'FIFA', 'BRAWLSTARS', 'AMONGUS', 'KIRBY'] },
    { id: 'peliculas', icon: '🎬', name: 'Películas y dibujos', words: ['SHREK', 'FROZEN', 'COCO', 'ENCANTO', 'BOBESPONJA', 'PEPPAPIG', 'DORAEMON', 'SIMBA', 'NEMO', 'BUZZ', 'WOODY', 'MULAN', 'ALADDIN', 'MOANA', 'PINOCHO', 'DUMBO', 'SPIDERMAN', 'BATMAN'] },
    { id: 'deportes', icon: '⚽', name: 'Deportes', words: ['FUTBOL', 'BALONCESTO', 'TENIS', 'NATACION', 'ATLETISMO', 'CICLISMO', 'BALONMANO', 'VOLEIBOL', 'GIMNASIA', 'PADEL', 'JUDO', 'KARATE', 'RUGBY', 'BEISBOL', 'HOCKEY', 'BOXEO', 'PATINAJE', 'SURF'] },
    { id: 'musica', icon: '🎵', name: 'Música', words: ['GUITARRA', 'PIANO', 'BATERIA', 'VIOLIN', 'FLAUTA', 'TROMPETA', 'CANCION', 'CANTANTE', 'MICROFONO', 'CONCIERTO', 'MELODIA', 'RITMO', 'TAMBOR', 'ACORDEON', 'ARPA', 'SAXOFON', 'ORQUESTA', 'DISCO'] },
    { id: 'paises', icon: '🌍', name: 'Países y ciudades', words: ['ESPANA', 'FRANCIA', 'ITALIA', 'PORTUGAL', 'ALEMANIA', 'MEXICO', 'JAPON', 'BRASIL', 'ARGENTINA', 'MADRID', 'BARCELONA', 'SEVILLA', 'PARIS', 'LONDRES', 'ROMA', 'VALENCIA', 'CANADA', 'EGIPTO'] },
    { id: 'profesiones', icon: '👩‍🚒', name: 'Profesiones', words: ['MEDICO', 'BOMBERO', 'POLICIA', 'COCINERO', 'PROFESOR', 'ENFERMERA', 'PILOTO', 'ALBANIL', 'ABOGADO', 'CARTERO', 'DENTISTA', 'PINTOR', 'ARQUITECTO', 'VETERINARIO', 'PANADERO', 'ELECTRICISTA', 'GRANJERO', 'ACTOR'] },
    { id: 'ciencia', icon: '🚀', name: 'Ciencia y espacio', words: ['PLANETA', 'COHETE', 'ASTRONAUTA', 'GALAXIA', 'LUNA', 'MARTE', 'JUPITER', 'SATURNO', 'COMETA', 'ATOMO', 'VOLCAN', 'GRAVEDAD', 'TELESCOPIO', 'MICROSCOPIO', 'ROBOT', 'CIENTIFICO', 'ORBITA', 'DINOSAURIO'] }
];
const HANG_WORDS = [].concat.apply([], HANG_CATS.map(c => c.words));
function hangCat(id) { return HANG_CATS.find(c => c.id === id) || null; }
function normLetters(str) { return String(str || '').toUpperCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^A-Z]/g, ''); }
// Escribir con el teclado (ordenador o móvil) mientras se juega al ahorcado en pantalla completa
let hangTyping = null, hangFocusWanted = false;
document.addEventListener('keydown', (e) => {
    if (!hangTyping || e.ctrlKey || e.metaKey || e.altKey) return;
    const t = e.target;
    if (t && /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName)) return;
    if (!e.key || e.key.length !== 1) return;
    const l = normLetters(e.key);
    if (l.length === 1) { e.preventDefault(); hangTyping(l); }
});
const HANG_MAX_ERRORS = 7;
// Cada pregunta: [texto, correcta, mala1, mala2] (el orden se mezcla de forma fija según el número de pregunta)
const QUIZ_BANK = [
    ['¿Cuántas patas tiene una araña?', '8', '6', '10'],
    ['¿Cuál es el planeta más grande del Sistema Solar?', 'Júpiter', 'Marte', 'Venus'],
    ['¿Qué color sale al mezclar azul y amarillo?', 'Verde', 'Naranja', 'Morado'],
    ['¿Cuál es la capital de España?', 'Madrid', 'Barcelona', 'Sevilla'],
    ['¿Cuántos días tiene una semana?', '7', '5', '10'],
    ['¿Qué animal es el "rey de la selva"?', 'El león', 'El oso', 'El lobo'],
    ['¿Cuántos lados tiene un triángulo?', '3', '4', '5'],
    ['¿Qué planeta se conoce como "el planeta rojo"?', 'Marte', 'Saturno', 'Mercurio'],
    ['¿Cuántos meses tiene un año?', '12', '10', '11'],
    ['¿Cuál es el océano más grande?', 'Pacífico', 'Atlántico', 'Índico'],
    ['¿Cuál es el animal más grande del mundo?', 'La ballena azul', 'El elefante', 'La jirafa'],
    ['¿Cuánto es 7 × 8?', '56', '54', '64'],
    ['¿Qué gas necesitamos respirar para vivir?', 'Oxígeno', 'Helio', 'Hidrógeno'],
    ['¿En qué país está la Torre Eiffel?', 'Francia', 'Italia', 'Alemania'],
    ['¿Cuántos continentes hay?', '7', '5', '6'],
    ['¿Qué parte de la planta absorbe el agua del suelo?', 'La raíz', 'La hoja', 'La flor'],
    ['¿Qué metal atrae un imán?', 'El hierro', 'El oro', 'La plata'],
    ['¿En qué estación del año hace más calor?', 'Verano', 'Invierno', 'Otoño'],
    ['¿Cuántos jugadores de cada equipo hay en el campo en un partido de fútbol?', '11', '9', '12'],
    ['¿Qué mamífero puede volar?', 'El murciélago', 'El pingüino', 'La ardilla'],
    ['¿Cuántos colores tiene el arcoíris?', '7', '5', '6'],
    ['¿Cuál es la capital de Francia?', 'París', 'Londres', 'Roma'],
    ['¿Qué instrumento tiene teclas blancas y negras?', 'El piano', 'La flauta', 'El tambor'],
    ['¿Cuánto es 100 ÷ 4?', '25', '20', '40'],
    ['¿Qué planeta es famoso por sus anillos?', 'Saturno', 'Marte', 'Neptuno'],
    ['¿Cuál es el hueso más largo del cuerpo humano?', 'El fémur', 'La costilla', 'El húmero'],
    ['¿Quién pintó "La Mona Lisa"?', 'Leonardo da Vinci', 'Picasso', 'Goya'],
    ['¿Cuántas horas tiene un día?', '24', '12', '48'],
    ['¿Qué animal pone huevos?', 'La gallina', 'La vaca', 'El perro'],
    ['¿Cuál es el animal terrestre más rápido?', 'El guepardo', 'El caballo', 'El elefante']
];
const QUIZ_ROUNDS = 5;
function quizDisplay(qIdx) {
    const q = QUIZ_BANK[qIdx];
    const opts = [q[1], q[2], q[3]], rot = qIdx % 3;
    return { text: q[0], options: opts.map((_, i) => opts[(i + rot) % 3]), correct: (3 - rot) % 3 };
}
function quizPick(n) {
    const idx = QUIZ_BANK.map((_, i) => i);
    for (let i = idx.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [idx[i], idx[j]] = [idx[j], idx[i]]; }
    return idx.slice(0, n);
}
function quizScore(qs, ansStr) {
    let s = 0;
    String(ansStr || '').split('').forEach((ch, i) => { if (qs[i] !== undefined && Number(ch) === quizDisplay(qs[i]).correct) s++; });
    return s;
}

// ───── Cuatro en raya: lógica ─────
const C4_COLS = 7, C4_ROWS = 6;
function c4Drop(board, col, piece) {
    if (col < 0 || col >= C4_COLS) return null;
    for (let r = C4_ROWS - 1; r >= 0; r--) {
        const i = r * C4_COLS + col;
        if (board[i] === '-') return board.slice(0, i) + piece + board.slice(i + 1);
    }
    return null;
}
function c4Winner(board) {
    const dirs = [[0, 1], [1, 0], [1, 1], [1, -1]];
    for (let r = 0; r < C4_ROWS; r++) for (let c = 0; c < C4_COLS; c++) {
        const p = board[r * C4_COLS + c];
        if (p === '-') continue;
        for (const [dr, dc] of dirs) {
            let k = 1;
            while (k < 4) {
                const rr = r + dr * k, cc = c + dc * k;
                if (rr < 0 || rr >= C4_ROWS || cc < 0 || cc >= C4_COLS || board[rr * C4_COLS + cc] !== p) break;
                k++;
            }
            if (k === 4) return p;
        }
    }
    return '';
}
function c4Full(board) { return board.indexOf('-') === -1; }
function c4Moves(board) { const m = []; for (let c = 0; c < C4_COLS; c++) if (board[c] === '-') m.push(c); return m; }
function c4Eval(board, me) {
    const opp = me === 'y' ? 'r' : 'y';
    let score = 0;
    for (let r = 0; r < C4_ROWS; r++) if (board[r * C4_COLS + 3] === me) score += 3;
    const dirs = [[0, 1], [1, 0], [1, 1], [1, -1]];
    for (let r = 0; r < C4_ROWS; r++) for (let c = 0; c < C4_COLS; c++) for (const [dr, dc] of dirs) {
        let mine = 0, theirs = 0, ok = true;
        for (let k = 0; k < 4; k++) {
            const rr = r + dr * k, cc = c + dc * k;
            if (rr < 0 || rr >= C4_ROWS || cc < 0 || cc >= C4_COLS) { ok = false; break; }
            const p = board[rr * C4_COLS + cc];
            if (p === me) mine++; else if (p === opp) theirs++;
        }
        if (!ok) continue;
        if (mine && !theirs) score += mine === 3 ? 5 : mine === 2 ? 2 : 0;
        if (theirs && !mine) score -= theirs === 3 ? 6 : theirs === 2 ? 2 : 0;
    }
    return score;
}
function c4Negamax(board, depth, alpha, beta, piece, ai) {
    const w = c4Winner(board);
    if (w) return (w === piece ? 1 : -1) * (100000 + depth);
    const moves = c4Moves(board);
    if (!moves.length) return 0;
    if (depth === 0) return (piece === ai ? 1 : -1) * c4Eval(board, ai);
    moves.sort((a, b) => Math.abs(3 - a) - Math.abs(3 - b));
    let best = -Infinity;
    const next = piece === 'r' ? 'y' : 'r';
    for (const m of moves) {
        const v = -c4Negamax(c4Drop(board, m, piece), depth - 1, -beta, -alpha, next, ai);
        if (v > best) best = v;
        if (v > alpha) alpha = v;
        if (alpha >= beta) break;
    }
    return best;
}
function c4Ai(board, level) {
    const moves = c4Moves(board);
    if (!moves.length) return -1;
    const rnd = (a) => a[Math.floor(Math.random() * a.length)];
    if (level === 'easy') return rnd(moves);
    for (const m of moves) if (c4Winner(c4Drop(board, m, 'y')) === 'y') return m;
    for (const m of moves) if (c4Winner(c4Drop(board, m, 'r')) === 'r') return m;
    if (level === 'normal') {
        const safe = moves.filter(m => { const nb = c4Drop(board, m, 'y'); const o = c4Moves(nb); return !o.some(x => c4Winner(c4Drop(nb, x, 'r')) === 'r'); });
        const pool = safe.length ? safe : moves;
        const center = pool.filter(m => m >= 2 && m <= 4);
        return rnd(center.length && Math.random() < 0.7 ? center : pool);
    }
    let bestV = -Infinity, bestM = moves[0];
    moves.slice().sort((a, b) => Math.abs(3 - a) - Math.abs(3 - b)).forEach(m => {
        const v = -c4Negamax(c4Drop(board, m, 'y'), 4, -Infinity, Infinity, 'r', 'y');
        if (v > bestV) { bestV = v; bestM = m; }
    });
    return bestM;
}

// ───── Tres en raya: IA ─────
function tttAi(board, level) {
    const empty = []; for (let i = 0; i < 9; i++) if (board[i] === '-') empty.push(i);
    if (!empty.length) return -1;
    const rnd = (a) => a[Math.floor(Math.random() * a.length)];
    if (level === 'easy') return rnd(empty);
    const put = (b, i, p) => b.slice(0, i) + p + b.slice(i + 1);
    for (const i of empty) if (tttWinner(put(board, i, 'o')) === 'o') return i;
    for (const i of empty) if (tttWinner(put(board, i, 'x')) === 'x') return i;
    if (level === 'normal') { if (board[4] === '-') return 4; return rnd(empty); }
    const mm = (b, p) => {
        const w = tttWinner(b);
        if (w === 'o') return 1; if (w === 'x') return -1;
        const em = []; for (let i = 0; i < 9; i++) if (b[i] === '-') em.push(i);
        if (!em.length) return 0;
        let best = p === 'o' ? -2 : 2;
        for (const i of em) { const v = mm(put(b, i, p), p === 'o' ? 'x' : 'o'); best = p === 'o' ? Math.max(best, v) : Math.min(best, v); }
        return best;
    };
    let bestV = -2, bestI = empty[0];
    empty.forEach(i => { const v = mm(put(board, i, 'o'), 'x'); if (v > bestV) { bestV = v; bestI = i; } });
    return bestI;
}

// ───── Piezas de pantalla compartidas (en el chat y contra la IA) ─────
function c4Render(container, board, canPlay, onCol) {
    const wrap = mkEl('div', 'c4-wrap');
    const drops = mkEl('div', 'c4-drops');
    for (let c = 0; c < C4_COLS; c++) {
        const b = mkEl('button', 'c4-drop', '⬇'); b.type = 'button'; b.setAttribute('aria-label', 'Columna ' + (c + 1));
        b.disabled = !(canPlay && board[c] === '-');
        b.addEventListener('click', (e) => { e.stopPropagation(); onCol(c); });
        drops.appendChild(b);
    }
    wrap.appendChild(drops);
    const grid = mkEl('div', 'c4-grid');
    for (let i = 0; i < C4_ROWS * C4_COLS; i++) {
        const p = board[i];
        grid.appendChild(mkEl('div', 'c4-cell' + (p === 'r' ? ' r' : p === 'y' ? ' y' : '')));
    }
    wrap.appendChild(grid);
    container.appendChild(wrap);
}
function hangErrors(word, letters) { let e = 0; String(letters || '').split('').forEach(l => { if (word.indexOf(l) === -1) e++; }); return e; }
function hangSolved(word, letters) { return word.split('').every(ch => String(letters || '').indexOf(ch) !== -1); }
function hangFigure(errs) {
    const NS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', '0 0 120 140'); svg.setAttribute('class', 'hang-fig');
    svg.setAttribute('role', 'img'); svg.setAttribute('aria-label', 'Fallos: ' + errs + ' de ' + HANG_MAX_ERRORS);
    const add = (tag, attrs, cls) => {
        const e = document.createElementNS(NS, tag);
        Object.keys(attrs).forEach(k => e.setAttribute(k, attrs[k]));
        e.setAttribute('class', cls || 'hf-body');
        svg.appendChild(e);
    };
    // Horca (siempre se ve)
    add('line', { x1: 10, y1: 132, x2: 80, y2: 132 }, 'hf-g');
    add('line', { x1: 30, y1: 132, x2: 30, y2: 10 }, 'hf-g');
    add('line', { x1: 30, y1: 10, x2: 82, y2: 10 }, 'hf-g');
    add('line', { x1: 30, y1: 32, x2: 52, y2: 10 }, 'hf-g');
    add('line', { x1: 80, y1: 10, x2: 80, y2: 26 }, 'hf-rope');
    // Una pieza nueva por cada fallo
    if (errs >= 1) add('circle', { cx: 80, cy: 38, r: 12, fill: 'none' });
    if (errs >= 2) add('line', { x1: 80, y1: 50, x2: 80, y2: 92 });
    if (errs >= 3) add('line', { x1: 80, y1: 60, x2: 63, y2: 80 });
    if (errs >= 4) add('line', { x1: 80, y1: 60, x2: 97, y2: 80 });
    if (errs >= 5) add('line', { x1: 80, y1: 92, x2: 65, y2: 120 });
    if (errs >= 6) add('line', { x1: 80, y1: 92, x2: 95, y2: 120 });
    if (errs >= 7) {
        add('line', { x1: 73, y1: 33, x2: 78, y2: 38 }, 'hf-face'); add('line', { x1: 78, y1: 33, x2: 73, y2: 38 }, 'hf-face');
        add('line', { x1: 82, y1: 33, x2: 87, y2: 38 }, 'hf-face'); add('line', { x1: 87, y1: 33, x2: 82, y2: 38 }, 'hf-face');
        add('path', { d: 'M73 46 Q80 40 87 46', fill: 'none' }, 'hf-face');
    }
    return svg;
}
function hangRender(container, word, letters, showWord, canGuess, onLetter, opts) {
    opts = opts || {};
    const errs = hangErrors(word, letters);
    const cat = opts.catId ? hangCat(opts.catId) : null;
    if (cat) container.appendChild(mkEl('div', 'hang-cat', 'Categoría: ' + cat.icon + ' ' + cat.name));
    container.appendChild(hangFigure(Math.min(HANG_MAX_ERRORS, errs)));
    const shown = word.split('').map(ch => (String(letters || '').indexOf(ch) !== -1 || showWord) ? ch : '_').join(' ');
    container.appendChild(mkEl('div', 'hang-word', shown));
    if (opts.typing) {
        hangTyping = (L) => { if (canGuess && String(letters || '').indexOf(L) === -1) onLetter(L); };
        if (canGuess) {
            const row = mkEl('div', 'hang-type');
            const inp = mkEl('input', 'hang-type-input');
            inp.type = 'text'; inp.autocomplete = 'off'; inp.autocapitalize = 'characters'; inp.spellcheck = false;
            inp.setAttribute('autocorrect', 'off'); inp.placeholder = '⌨️ Escribe una letra';
            inp.addEventListener('input', () => {
                const ls = normLetters(inp.value); inp.value = '';
                if (ls.length) { hangFocusWanted = true; hangTyping(ls[ls.length - 1]); }
            });
            row.appendChild(inp);
            container.appendChild(row);
            if (hangFocusWanted) setTimeout(() => { try { inp.focus(); } catch (e) { } }, 0);
        }
    }
    const kb = mkEl('div', 'hang-kb');
    'ABCDEFGHIJKLMNOPQRSTUVWXYZ'.split('').forEach(L => {
        const used = String(letters || '').indexOf(L) !== -1;
        const b = mkEl('button', 'hang-key' + (used ? (word.indexOf(L) !== -1 ? ' good' : ' bad') : ''), L);
        b.type = 'button'; b.disabled = used || !canGuess;
        b.addEventListener('click', (e) => { e.stopPropagation(); onLetter(L); });
        kb.appendChild(b);
    });
    container.appendChild(kb);
}
function guessHint(n, secret) { return n === secret ? '✅' : (n < secret ? '⬆️ más alto' : '⬇️ más bajo'); }

// ───── Juegos en el chat: nuevos tipos ─────
async function createGameExtra(kind, opts) {
    if (!canSendGame() || !auth.currentUser) return;
    const me = auth.currentUser.uid, other = activeChatUser.uid;
    const g426 = makeGame426(kind, opts, me, other) || makeGame427(kind, opts, me, other);
    if (g426) { closeGameMenu(); recordPlayed(kind); await sendMessage(g426.text, 'game', false, { game: g426.game }); return; }
    let game, text;
    if (kind === 'c4') { game = { kind: 'c4', board: '-'.repeat(C4_ROWS * C4_COLS), r: me, y: other, turn: me, status: 'playing', winner: '' }; text = '🎮 Cuatro en raya'; }
    else if (kind === 'hang') { game = { kind: 'hang', setter: me, guesser: other, word: opts.word, cat: opts.cat || '', letters: '', status: 'playing' }; text = '🎮 Ahorcado'; }
    else if (kind === 'guess') { game = { kind: 'guess', setter: me, guesser: other, secret: opts.secret, guesses: [], status: 'playing' }; text = '🎮 Adivina el número'; }
    else { game = { kind: 'quiz', a: me, b: other, qs: quizPick(QUIZ_ROUNDS), ans: {}, status: 'playing' }; text = '🎮 Trivial'; }
    closeGameMenu();
    await sendMessage(text, 'game', false, { game: game });
}
async function updateGame(msgId, next) {
    try { await db.collection('messages').doc(msgId).update({ game: next }); recordPlayed(next && next.kind); }
    catch (e) { console.error('Error en el juego:', e); showToast('No se pudo jugar. Inténtalo otra vez.', 3000); }
}
function findGameMsg(msgId, kind) {
    const m = allMessages.find(x => x.id === msgId);
    return (m && m.game && m.game.kind === kind && auth.currentUser) ? m : null;
}
async function playC4(msgId, col) {
    const m = findGameMsg(msgId, 'c4'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid;
    if (g.status !== 'playing' || g.turn !== me) return;
    const piece = g.r === me ? 'r' : 'y';
    const board = c4Drop(g.board, col, piece); if (!board) return;
    const next = Object.assign({}, g, { board: board, turn: g.turn === g.r ? g.y : g.r });
    if (c4Winner(board)) { next.status = 'won'; next.winner = me; }
    else if (c4Full(board)) { next.status = 'draw'; next.winner = ''; }
    await updateGame(msgId, next);
}
async function playHang(msgId, letter) {
    const m = findGameMsg(msgId, 'hang'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid;
    if (g.status !== 'playing' || g.guesser !== me || !/^[A-Z]$/.test(letter) || String(g.letters || '').indexOf(letter) !== -1) return;
    const letters = String(g.letters || '') + letter;
    const next = Object.assign({}, g, { letters: letters });
    if (hangSolved(g.word, letters)) next.status = 'won';
    else if (hangErrors(g.word, letters) >= HANG_MAX_ERRORS) next.status = 'lost';
    await updateGame(msgId, next);
}
async function playGuess(msgId, n) {
    const m = findGameMsg(msgId, 'guess'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid;
    const prev = Array.isArray(g.guesses) ? g.guesses : [];
    if (g.status !== 'playing' || g.guesser !== me || !Number.isInteger(n) || n < 1 || n > 100 || prev.indexOf(n) !== -1) return;
    const next = Object.assign({}, g, { guesses: prev.concat([n]) });
    if (n === g.secret) next.status = 'won';
    await updateGame(msgId, next);
}
async function playQuiz(msgId, opt) {
    const m = findGameMsg(msgId, 'quiz'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid;
    if ((me !== g.a && me !== g.b) || !(opt >= 0 && opt <= 2)) return;
    const mine = String((g.ans || {})[me] || '');
    if (mine.length >= g.qs.length) return;
    try { await db.collection('messages').doc(msgId).update({ ['game.ans.' + me]: mine + String(opt) }); }
    catch (e) { console.error('Error en el juego:', e); showToast('No se pudo jugar. Inténtalo otra vez.', 3000); }
}
function gameRematchExtra(msg) {
    const g = msg.game;
    if (G426_KINDS.includes(g.kind)) return gameRematch426(msg);
    if (G427_KINDS.includes(g.kind)) return gameRematch427(msg);
    if (g.kind === 'c4') return sendMessage('🎮 Cuatro en raya', 'game', false, { game: { kind: 'c4', board: '-'.repeat(C4_ROWS * C4_COLS), r: g.y, y: g.r, turn: g.y, status: 'playing', winner: '' } });
    if (g.kind === 'quiz') return sendMessage('🎮 Trivial', 'game', false, { game: { kind: 'quiz', a: g.b, b: g.a, qs: quizPick(QUIZ_ROUNDS), ans: {}, status: 'playing' } });
    openGameMenu(g.kind); // ahorcado y adivina: quien pulsa piensa la palabra/número
    if (canSendGame()) { gameMenu.step = 'setup'; renderGameMenu(); }
}
function rematchBtn(msg, label) {
    const r = mkEl('button', 'game-rematch', label || '🔁 Revancha'); r.type = 'button';
    r.addEventListener('click', (e) => { e.stopPropagation(); gameRematch(msg); });
    return r;
}
function buildGameBoxExtra(box, msg) {
    const g = msg.game, me = auth.currentUser.uid;
    if (G426_KINDS.includes(g.kind)) { buildGameBox426(box, msg); return; }
    if (G427_KINDS.includes(g.kind)) { buildGameBox427(box, msg); return; }
    if (g.kind === 'c4') {
        box.appendChild(mkEl('div', 'game-title', '🔴🟡 Cuatro en raya'));
        box.appendChild(mkEl('div', 'game-players', nameOfUid(g.r) + ' = 🔴  ·  ' + nameOfUid(g.y) + ' = 🟡'));
        c4Render(box, g.board, g.status === 'playing' && g.turn === me, (c) => playC4(msg.id, c));
        let status;
        if (g.status === 'playing') status = g.turn === me ? '👉 Te toca' : '⏳ Turno de ' + nameOfUid(g.turn);
        else if (g.status === 'draw') status = '🤝 Empate';
        else status = g.winner === me ? '🎉 ¡Ganaste!' : '😅 Ganó ' + nameOfUid(g.winner);
        box.appendChild(mkEl('div', 'game-status', status));
        trackGameResult(msg, g.status === 'playing' ? 'playing' : 'finished', g.status === 'won' ? g.winner : '');
        if (g.status !== 'playing') box.appendChild(rematchBtn(msg));
        return;
    }
    if (g.kind === 'hang') {
        const iGuess = me === g.guesser, iSet = me === g.setter;
        box.appendChild(mkEl('div', 'game-title', '🔤 Ahorcado'));
        box.appendChild(mkEl('div', 'game-players', iSet ? ('Tu palabra para ' + nameOfUid(g.guesser)) : (nameOfUid(g.setter) + ' ha pensado una palabra')));
        hangRender(box, String(g.word || ''), g.letters, iSet || g.status !== 'playing', g.status === 'playing' && iGuess, (L) => playHang(msg.id, L), { catId: g.cat, typing: box.dataset.full === '1' });
        let status;
        if (g.status === 'playing') status = iGuess ? '👉 Elige una letra' : '⏳ ' + nameOfUid(g.guesser) + ' está adivinando…';
        else if (g.status === 'won') status = iGuess ? '🎉 ¡La adivinaste!' : '😅 ' + nameOfUid(g.guesser) + ' la adivinó';
        else status = iGuess ? '😅 Perdiste: era ' + g.word : '🎉 ¡Ganaste! No la adivinó';
        box.appendChild(mkEl('div', 'game-status', status));
        const won = g.status === 'won' ? g.guesser : (g.status === 'lost' ? g.setter : '');
        trackGameResult(msg, g.status === 'playing' ? 'playing' : 'finished', won);
        if (g.status !== 'playing') box.appendChild(rematchBtn(msg, '🔁 Jugar otra (pienso yo)'));
        return;
    }
    if (g.kind === 'guess') {
        const iGuess = me === g.guesser, iSet = me === g.setter;
        const guesses = Array.isArray(g.guesses) ? g.guesses : [];
        box.appendChild(mkEl('div', 'game-title', '🔢 Adivina el número (1-100)'));
        box.appendChild(mkEl('div', 'game-players', iSet ? ('Tu número secreto: ' + g.secret) : (nameOfUid(g.setter) + ' ha pensado un número')));
        if (guesses.length) {
            const list = mkEl('div', 'guess-list');
            guesses.slice(-6).forEach(n => list.appendChild(mkEl('div', 'guess-row', n + '  ' + guessHint(n, g.secret))));
            box.appendChild(list);
        }
        if (g.status === 'playing' && iGuess) {
            const row = mkEl('div', 'guess-input-row');
            const inp = mkEl('input'); inp.type = 'number'; inp.min = '1'; inp.max = '100'; inp.placeholder = '1-100';
            const go = mkEl('button', 'guess-go', 'Probar'); go.type = 'button';
            const send = () => { const n = Number(inp.value); if (inp.value !== '') playGuess(msg.id, n); };
            go.addEventListener('click', (e) => { e.stopPropagation(); send(); });
            inp.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); e.stopPropagation(); send(); } });
            inp.addEventListener('click', (e) => e.stopPropagation());
            row.appendChild(inp); row.appendChild(go); box.appendChild(row);
        }
        let status;
        if (g.status === 'playing') status = iGuess ? ('👉 Intento ' + (guesses.length + 1)) : '⏳ ' + nameOfUid(g.guesser) + ' está probando…';
        else status = iGuess ? ('🎉 ¡Lo adivinaste en ' + guesses.length + (guesses.length === 1 ? ' intento!' : ' intentos!')) : ('😮 ' + nameOfUid(g.guesser) + ' lo adivinó en ' + guesses.length + (guesses.length === 1 ? ' intento' : ' intentos'));
        box.appendChild(mkEl('div', 'game-status', status));
        trackGameResult(msg, g.status === 'playing' ? 'playing' : 'finished', g.status === 'won' ? g.guesser : '');
        if (g.status !== 'playing') box.appendChild(rematchBtn(msg, '🔁 Jugar otra (pienso yo)'));
        return;
    }
    // Trivial
    const qs = Array.isArray(g.qs) ? g.qs : [];
    const ans = g.ans || {};
    const players = [g.a, g.b];
    const iPlay = players.indexOf(me) !== -1;
    const mineStr = String(ans[me] || '');
    const bothDone = players.every(u => String(ans[u] || '').length >= qs.length);
    box.appendChild(mkEl('div', 'game-title', '🧠 Trivial (' + qs.length + ' preguntas)'));
    box.appendChild(mkEl('div', 'game-players', nameOfUid(g.a) + '  vs  ' + nameOfUid(g.b)));
    if (bothDone) {
        const sa = quizScore(qs, ans[g.a]), sb = quizScore(qs, ans[g.b]);
        const row = mkEl('div', 'rps-reveal');
        [[g.a, sa], [g.b, sb]].forEach(([u, s]) => {
            const side = mkEl('div', 'rps-side');
            side.appendChild(mkEl('div', 'rps-icon', s + '/' + qs.length));
            side.appendChild(mkEl('div', 'rps-who', nameOfUid(u)));
            row.appendChild(side);
        });
        box.appendChild(row);
        const winner = sa === sb ? '' : (sa > sb ? g.a : g.b);
        box.appendChild(mkEl('div', 'game-status', sa === sb ? '🤝 Empate' : (winner === me ? '🎉 ¡Ganaste!' : '😅 Ganó ' + nameOfUid(winner))));
        trackGameResult(msg, 'finished', winner);
        box.appendChild(rematchBtn(msg));
        return;
    }
    trackGameResult(msg, 'playing', '');
    if (iPlay && mineStr.length < qs.length) {
        const qd = quizDisplay(qs[mineStr.length]);
        box.appendChild(mkEl('div', 'quiz-progress', 'Pregunta ' + (mineStr.length + 1) + ' de ' + qs.length));
        box.appendChild(mkEl('div', 'quiz-q', qd.text));
        const opts = mkEl('div', 'quiz-options');
        qd.options.forEach((t, i) => {
            const b = mkEl('button', 'quiz-opt', t); b.type = 'button';
            b.addEventListener('click', (e) => { e.stopPropagation(); playQuiz(msg.id, i); });
            opts.appendChild(b);
        });
        box.appendChild(opts);
    } else if (iPlay) {
        const other = me === g.a ? g.b : g.a;
        box.appendChild(mkEl('div', 'game-status', 'Tu resultado: ' + quizScore(qs, mineStr) + '/' + qs.length + '. ⏳ Esperando a ' + nameOfUid(other) + '…'));
    } else {
        box.appendChild(mkEl('div', 'game-status', '⏳ Esperando a los jugadores…'));
    }
}

// ───── Jugar contra la IA (ventana propia, no se envía nada al chat) ─────
let localGameCleanup = null;
function closeLocalGame() {
    if (localGameCleanup) { try { localGameCleanup(); } catch (e) { } localGameCleanup = null; }
    const ov = document.getElementById('local-game');
    hangTyping = null; hangFocusWanted = false; sdkKey = null;
    if (ov) ov.style.display = 'none';
}
function openLocalGame(kind) {
    let ov = document.getElementById('local-game');
    if (!ov) {
        ov = mkEl('div'); ov.id = 'local-game';
        ov.innerHTML = '<div class="local-game-card"><div class="local-game-head"><h3 id="local-game-title"></h3><button type="button" id="local-game-close" title="Cerrar">✕</button></div><div id="local-game-body" class="fs-body"></div></div>';
        document.body.appendChild(ov);
        ov.querySelector('#local-game-close').addEventListener('click', closeLocalGame);
        ov.addEventListener('click', (e) => { if (e.target === ov) closeLocalGame(); });
    }
    if (localGameCleanup) { try { localGameCleanup(); } catch (e) { } localGameCleanup = null; }
    hangTyping = null; hangFocusWanted = false;
    const info = gameInfo(kind);
    ov.querySelector('#local-game-title').textContent = info.icon + ' ' + info.name + (info.solo ? ' · solo' : ' · contra la IA');
    const body = ov.querySelector('#local-game-body');
    body.innerHTML = '';
    ov.style.display = 'flex';
    const timers = [];
    localGameCleanup = () => { timers.forEach(clearTimeout); sdkKey = null; };
    const later = (fn, ms) => { const t = setTimeout(fn, ms); timers.push(t); };
    const runners = { ttt: localTtt, c4: localC4, rps: localRps, hang: localHang, guess: localGuess, quiz: localQuiz, mem: localMem, ws: localWs, wyr: localDuo('wyr'), snt: localDuo('snt'), fleet: localFleet, chk: localChk, chess: localChess, dom: localDom, escoba: localEscoba, chain: localChain, pn: localPn, coin: localCoin, qq: localQq, tod: localTod, mole: localMole, sdk: localSdk };
    recordPlayed(kind);
    (runners[kind] || localTtt)(body, later);
}
function levelSelect(onChange) {
    const row = mkEl('div', 'local-level');
    row.appendChild(mkEl('span', '', 'Nivel:'));
    const sel = mkEl('select');
    [['easy', 'Fácil'], ['normal', 'Normal'], ['hard', 'Difícil']].forEach(([v, t]) => { const o = mkEl('option', '', t); o.value = v; if (v === 'normal') o.selected = true; sel.appendChild(o); });
    sel.addEventListener('change', () => onChange(sel.value));
    row.appendChild(sel);
    return { row: row, get: () => sel.value };
}
function playAgainBtn(fn) { const b = mkEl('button', 'btn-login local-again', '🔁 Otra partida'); b.type = 'button'; b.addEventListener('click', fn); return b; }

function localTtt(body, later) {
    let board, over, thinking = false;
    const lv = levelSelect(() => start());
    function start() { board = '---------'; over = false; thinking = false; draw('👉 Empiezas tú (✕)'); }
    function draw(status) {
        body.innerHTML = '';
        body.appendChild(lv.row);
        const grid = mkEl('div', 'ttt-grid');
        for (let i = 0; i < 9; i++) {
            const c = board[i];
            const cell = mkEl('button', 'ttt-cell' + (c === 'x' ? ' x' : c === 'o' ? ' o' : ''), c === 'x' ? '✕' : c === 'o' ? '○' : '');
            cell.type = 'button'; cell.disabled = over || thinking || c !== '-';
            cell.addEventListener('click', () => human(i));
            grid.appendChild(cell);
        }
        body.appendChild(mkEl('div', 'local-center')).appendChild(grid);
        body.appendChild(mkEl('div', 'game-status', status));
        if (over) body.appendChild(playAgainBtn(start));
    }
    function finish() {
        const w = tttWinner(board);
        if (w === 'x') { over = true; draw('🎉 ¡Ganaste!'); localWin('ttt'); return true; }
        if (w === 'o') { over = true; draw('😅 Ganó la IA'); return true; }
        if (board.indexOf('-') === -1) { over = true; draw('🤝 Empate'); return true; }
        return false;
    }
    function human(i) {
        if (over || thinking || board[i] !== '-') return;
        board = board.slice(0, i) + 'x' + board.slice(i + 1);
        if (finish()) return;
        thinking = true; draw('🤖 Pensando…');
        later(() => {
            const m = tttAi(board, lv.get());
            if (m >= 0) board = board.slice(0, m) + 'o' + board.slice(m + 1);
            thinking = false;
            if (!finish()) draw('👉 Te toca');
        }, 450);
    }
    start();
}
function localC4(body, later) {
    let board, over, thinking = false;
    const lv = levelSelect(() => start());
    function start() { board = '-'.repeat(C4_ROWS * C4_COLS); over = false; thinking = false; draw('👉 Empiezas tú (🔴)'); }
    function draw(status) {
        body.innerHTML = '';
        body.appendChild(lv.row);
        const holder = mkEl('div', 'local-center');
        c4Render(holder, board, !over && !thinking, human);
        body.appendChild(holder);
        body.appendChild(mkEl('div', 'game-status', status));
        if (over) body.appendChild(playAgainBtn(start));
    }
    function finish() {
        const w = c4Winner(board);
        if (w === 'r') { over = true; draw('🎉 ¡Ganaste!'); localWin('c4'); return true; }
        if (w === 'y') { over = true; draw('😅 Ganó la IA'); return true; }
        if (c4Full(board)) { over = true; draw('🤝 Empate'); return true; }
        return false;
    }
    function human(col) {
        if (over || thinking) return;
        const nb = c4Drop(board, col, 'r'); if (!nb) return;
        board = nb;
        if (finish()) return;
        thinking = true; draw('🤖 Pensando…');
        later(() => {
            const m = c4Ai(board, lv.get());
            if (m >= 0) board = c4Drop(board, m, 'y');
            thinking = false;
            if (!finish()) draw('👉 Te toca');
        }, 500);
    }
    start();
}
function localRps(body, later) {
    let me = 0, ai = 0, last = '';
    function draw() {
        body.innerHTML = '';
        body.appendChild(mkEl('div', 'game-status', 'Tú ' + me + '  ·  IA ' + ai));
        if (last) body.appendChild(mkEl('div', 'game-players', last));
        const row = mkEl('div', 'rps-choices');
        ['r', 'p', 's'].forEach(k => {
            const b = mkEl('button', 'rps-btn', RPS_ICONS[k]); b.type = 'button'; b.title = RPS_NAMES[k];
            b.addEventListener('click', () => {
                const picks = ['r', 'p', 's'], a = picks[Math.floor(Math.random() * 3)];
                const out = rpsOutcome(k, a);
                if (out === 'a') { me++; fireConfetti(); } else if (out === 'b') ai++;
                last = RPS_ICONS[k] + '  vs  ' + RPS_ICONS[a] + '  →  ' + (out === 'draw' ? '🤝 Empate' : out === 'a' ? '🎉 ¡Ganas!' : '😅 Gana la IA');
                draw();
            });
            row.appendChild(b);
        });
        body.appendChild(row);
        body.appendChild(mkEl('div', 'local-note', 'Elige una opción para jugar otra ronda.'));
    }
    draw();
}
function localHang(body) {
    let cat = null, word = '', letters = '', over = false, picking = false;
    function nextWord() { word = cat.words[Math.floor(Math.random() * cat.words.length)]; letters = ''; over = false; }
    function guess(L) {
        if (over || !cat || letters.indexOf(L) !== -1) return;
        letters += L;
        if (hangSolved(word, letters)) { over = true; draw(); localWin('hang'); return; }
        if (hangErrors(word, letters) >= HANG_MAX_ERRORS) over = true;
        draw();
    }
    function draw() {
        body.innerHTML = '';
        hangTyping = null;
        const top = mkEl('div', 'hang-top');
        const cb = mkEl('button', 'hang-cat-btn', '📂 Categorías'); cb.type = 'button';
        cb.addEventListener('click', () => { picking = !picking; draw(); });
        top.appendChild(cb);
        if (cat) top.appendChild(mkEl('span', 'hang-cat-now', cat.icon + ' ' + cat.name));
        body.appendChild(top);
        if (picking) {
            const grid = mkEl('div', 'hang-cat-grid');
            HANG_CATS.forEach(c => {
                const o = mkEl('button', 'hang-cat-opt' + (cat && cat.id === c.id ? ' selected' : ''), c.icon + ' ' + c.name);
                o.type = 'button'; o.dataset.cat = c.id;
                o.addEventListener('click', () => { cat = c; picking = false; nextWord(); draw(); });
                grid.appendChild(o);
            });
            body.appendChild(grid);
            return;
        }
        if (!cat) { body.appendChild(mkEl('div', 'hang-need', '¡Selecciona categoría!')); return; }
        body.appendChild(mkEl('div', 'game-players', 'La IA ha pensado una palabra de ' + word.length + ' letras'));
        hangRender(body, word, letters, over, !over, guess, { typing: true });
        if (over) {
            const won = hangSolved(word, letters);
            body.appendChild(mkEl('div', 'game-status', won ? '🎉 ¡La adivinaste!' : '😅 Perdiste: era ' + word));
            body.appendChild(playAgainBtn(() => { nextWord(); draw(); }));
        } else body.appendChild(mkEl('div', 'game-status', '👉 Elige o escribe una letra'));
    }
    draw();
}
function localGuess(body) {
    let secret, tries, msg, over;
    const BEST_KEY = 'chatsek-guess-best';
    function best() { try { return Number(localStorage.getItem(BEST_KEY)) || 0; } catch (e) { return 0; } }
    function start() { secret = 1 + Math.floor(Math.random() * 100); tries = []; msg = 'He pensado un número del 1 al 100. ¿Cuál es?'; over = false; draw(); }
    function draw() {
        body.innerHTML = '';
        body.appendChild(mkEl('div', 'game-players', msg));
        if (tries.length) {
            const list = mkEl('div', 'guess-list');
            tries.slice(-6).forEach(n => list.appendChild(mkEl('div', 'guess-row', n + '  ' + guessHint(n, secret))));
            body.appendChild(list);
        }
        if (!over) {
            const row = mkEl('div', 'guess-input-row');
            const inp = mkEl('input'); inp.type = 'number'; inp.min = '1'; inp.max = '100'; inp.placeholder = '1-100';
            const go = mkEl('button', 'guess-go', 'Probar'); go.type = 'button';
            const send = () => {
                const n = Number(inp.value);
                if (inp.value === '' || !Number.isInteger(n) || n < 1 || n > 100) { msg = 'Escribe un número entero del 1 al 100.'; draw(); return; }
                if (tries.indexOf(n) !== -1) { msg = 'Ese ya lo probaste.'; draw(); return; }
                tries.push(n);
                if (n === secret) {
                    over = true;
                    const b = best();
                    msg = '🎉 ¡Lo adivinaste en ' + tries.length + (tries.length === 1 ? ' intento!' : ' intentos!');
                    if (!b || tries.length < b) { try { localStorage.setItem(BEST_KEY, String(tries.length)); } catch (e) { } msg += ' ¡Nuevo récord!'; }
                    else msg += ' (tu récord: ' + b + ')';
                    draw(); localWin('guess'); return;
                }
                msg = n < secret ? '⬆️ Más alto' : '⬇️ Más bajo';
                draw();
            };
            go.addEventListener('click', send);
            inp.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); send(); } });
            row.appendChild(inp); row.appendChild(go); body.appendChild(row);
            setTimeout(() => inp.focus(), 30);
        } else body.appendChild(playAgainBtn(start));
        const b = best();
        if (b) body.appendChild(mkEl('div', 'local-note', '🏆 Tu récord: ' + b + (b === 1 ? ' intento' : ' intentos')));
    }
    start();
}
function localQuiz(body) {
    let qs, i, score, answered;
    function start() { qs = quizPick(QUIZ_ROUNDS); i = 0; score = 0; answered = -1; draw(); }
    function draw() {
        body.innerHTML = '';
        if (i >= qs.length) {
            body.appendChild(mkEl('div', 'rps-icon local-score', score + '/' + qs.length));
            body.appendChild(mkEl('div', 'game-status', score === qs.length ? '🏆 ¡Perfecto!' : score >= 3 ? '🎉 ¡Muy bien!' : '💪 ¡Sigue practicando!'));
            if (score >= 4) localWin('quiz');
            body.appendChild(playAgainBtn(start));
            return;
        }
        const qd = quizDisplay(qs[i]);
        body.appendChild(mkEl('div', 'quiz-progress', 'Pregunta ' + (i + 1) + ' de ' + qs.length + ' · Aciertos: ' + score));
        body.appendChild(mkEl('div', 'quiz-q', qd.text));
        const opts = mkEl('div', 'quiz-options');
        qd.options.forEach((t, k) => {
            let cls = 'quiz-opt';
            if (answered >= 0) { if (k === qd.correct) cls += ' good'; else if (k === answered) cls += ' bad'; }
            const b = mkEl('button', cls, t); b.type = 'button'; b.disabled = answered >= 0;
            b.addEventListener('click', () => { answered = k; if (k === qd.correct) score++; draw(); });
            opts.appendChild(b);
        });
        body.appendChild(opts);
        if (answered >= 0) {
            const nx = mkEl('button', 'btn-login local-again', i + 1 >= qs.length ? 'Ver resultado' : 'Siguiente ➜'); nx.type = 'button';
            nx.addEventListener('click', () => { i++; answered = -1; draw(); });
            body.appendChild(nx);
        }
    }
    start();
}

(function setupGameUi424() {
    const b = document.getElementById('plus-game');
    if (b) b.addEventListener('click', () => { closePlusMenu(); openGameMenu(null); });
    const close = document.getElementById('close-game-modal');
    if (close) close.addEventListener('click', closeGameMenu);
    if (gameModal) gameModal.addEventListener('click', (e) => { if (e.target === gameModal) closeGameMenu(); });
})();


// ───── v3.4.25: partidas del chat en pantalla completa ─────
let gameFullId = null;
function closeGameFull() {
    gameFullId = null; hangTyping = null; hangFocusWanted = false;
    const ov = document.getElementById('game-full');
    if (ov) ov.style.display = 'none';
}
function renderGameFull() {
    const ov = document.getElementById('game-full');
    if (!ov || !gameFullId) return;
    const m = allMessages.find(x => x.id === gameFullId);
    if (!m || !m.game || !auth.currentUser) { closeGameFull(); return; }
    const info = gameInfo(m.game.kind);
    ov.querySelector('#game-full-title').textContent = info.icon + ' ' + info.name;
    const body = ov.querySelector('#game-full-body');
    body.innerHTML = '';
    hangTyping = null;
    const box = mkEl('div'); box.dataset.full = '1';
    body.appendChild(box);
    buildGameBox(box, m);
}
function openGameFull(msgId) {
    let ov = document.getElementById('game-full');
    if (!ov) {
        ov = mkEl('div'); ov.id = 'game-full';
        ov.innerHTML = '<div class="local-game-card"><div class="local-game-head"><h3 id="game-full-title"></h3><button type="button" id="game-full-close" title="Cerrar">✕</button></div><div id="game-full-body" class="fs-body"></div></div>';
        document.body.appendChild(ov);
        ov.querySelector('#game-full-close').addEventListener('click', closeGameFull);
    }
    gameFullId = msgId; hangFocusWanted = false;
    ov.style.display = 'flex';
    renderGameFull();
}
function refreshGameFull() { if (gameFullId) renderGameFull(); }


// ═══════════════════════════════════════════════════════════════════════
// v3.4.26: juegos nuevos (dibujar, memoria, sopa de letras, ¿qué prefieres?,
// sí/no/tal vez/nunca), insignias y rachas, mensajes destacados e instalar app
// ═══════════════════════════════════════════════════════════════════════
GAME_LIST.push(
    { kind: 'draw', icon: '🎨', name: 'Dibujar y adivinar', noAi: true },
    { kind: 'mem', icon: '🃏', name: 'Memoria (parejas)' },
    { kind: 'ws', icon: '🔎', name: 'Sopa de letras' },
    { kind: 'wyr', icon: '🤔', name: '¿Qué prefieres?' },
    { kind: 'snt', icon: '🎭', name: 'Sí, no, tal vez o nunca' }
);
const G426_KINDS = ['draw', 'mem', 'ws', 'wyr', 'snt'];
G426_KINDS.forEach(k => GAME_NEW_KINDS.push(k));

function mulberry32(a) {
    return function () {
        a |= 0; a = a + 0x6D2B79F5 | 0;
        let t = Math.imul(a ^ a >>> 15, 1 | a);
        t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t;
        return ((t ^ t >>> 14) >>> 0) / 4294967296;
    };
}
function shuffled(arr, rnd) {
    const a = arr.slice(); const r = rnd || Math.random;
    for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(r() * (i + 1)); const t = a[i]; a[i] = a[j]; a[j] = t; }
    return a;
}
function pickN(n, count) { return shuffled(Array.from({ length: n }, (_, i) => i)).slice(0, count); }

// ───── Insignias y rachas ─────
const BADGES = [
    { id: 'w1', icon: '🥉', name: 'Primera victoria', need: 'Gana 1 partida', test: s => (s.wins || 0) >= 1 },
    { id: 'w5', icon: '🏅', name: '5 victorias', need: 'Gana 5 partidas', test: s => (s.wins || 0) >= 5 },
    { id: 'w25', icon: '🥈', name: '25 victorias', need: 'Gana 25 partidas', test: s => (s.wins || 0) >= 25 },
    { id: 'w100', icon: '🥇', name: '100 victorias', need: 'Gana 100 partidas', test: s => (s.wins || 0) >= 100 },
    { id: 's3', icon: '🔥', name: 'Racha de 3 días', need: 'Entra 3 días seguidos', test: s => ((s.streak && s.streak.best) || 0) >= 3 },
    { id: 's7', icon: '⚡', name: 'Racha de 7 días', need: 'Entra 7 días seguidos', test: s => ((s.streak && s.streak.best) || 0) >= 7 },
    { id: 's30', icon: '🌟', name: 'Racha de 30 días', need: 'Entra 30 días seguidos', test: s => ((s.streak && s.streak.best) || 0) >= 30 },
    { id: 'p3', icon: '🎮', name: 'Curioso', need: 'Prueba 3 juegos distintos', test: s => Object.keys(s.played || {}).length >= 3 },
    { id: 'pall', icon: '🧩', name: 'Campeón de juegos', need: 'Prueba todos los juegos', test: s => Object.keys(s.played || {}).length >= GAME_LIST.length }
];
function earnedBadgeIds(st) { return BADGES.filter(b => b.test(st || {})).map(b => b.id); }
function currentStreak(st) {
    const s = (st && st.streak) || {};
    if (!s.last) return 0;
    const y = new Date(); y.setDate(y.getDate() - 1);
    return (s.last === dateKey() || s.last === dateKey(y)) ? (s.count || 0) : 0;
}
function announceNewBadges(before, after) {
    const had = new Set(earnedBadgeIds(before));
    earnedBadgeIds(after).forEach(id => {
        if (!had.has(id)) { const b = BADGES.find(x => x.id === id); showToast('🏅 ¡Insignia nueva! ' + b.icon + ' ' + b.name, 5000); }
    });
}
async function recordWin(kind) {
    if (!auth.currentUser || !currentUserData) return;
    try {
        const before = JSON.parse(JSON.stringify(currentUserData.stats || {}));
        const st = currentUserData.stats = currentUserData.stats || {};
        st.wins = (st.wins || 0) + 1;
        st.played = st.played || {};
        if (kind) st.played[kind] = true;
        announceNewBadges(before, st);
        const upd = { 'stats.wins': firebase.firestore.FieldValue.increment(1) };
        if (kind) upd['stats.played.' + kind] = true;
        await db.collection('users').doc(auth.currentUser.uid).update(upd);
    } catch (e) { console.warn('No se pudo guardar la victoria:', e.message); }
}
async function recordPlayed(kind) {
    if (!kind || !auth.currentUser || !currentUserData) return;
    const st = currentUserData.stats || {};
    if (st.played && st.played[kind]) return;
    try {
        const before = JSON.parse(JSON.stringify(st));
        currentUserData.stats = Object.assign({}, st, { played: Object.assign({}, st.played || {}, { [kind]: true }) });
        announceNewBadges(before, currentUserData.stats);
        await db.collection('users').doc(auth.currentUser.uid).update({ ['stats.played.' + kind]: true });
    } catch (e) { console.warn('No se pudo guardar el juego probado:', e.message); }
}
function localWin(kind) { fireConfetti(); recordWin(kind); }
async function touchStreak() {
    try {
        if (!auth.currentUser || !currentUserData) return;
        const st = currentUserData.stats || {};
        const s = st.streak || {};
        const today = dateKey();
        if (s.last === today) return;
        const y = new Date(); y.setDate(y.getDate() - 1);
        const count = s.last === dateKey(y) ? (s.count || 0) + 1 : 1;
        const best = Math.max(s.best || 0, count);
        const before = JSON.parse(JSON.stringify(st));
        const streak = { last: today, count: count, best: best };
        currentUserData.stats = Object.assign({}, st, { streak: streak });
        announceNewBadges(before, currentUserData.stats);
        await db.collection('users').doc(auth.currentUser.uid).update({ 'stats.streak': streak });
    } catch (e) { console.warn('No se pudo guardar la racha:', e.message); }
}
function closeBadgesModal() { const m = document.getElementById('badges-modal'); if (m) m.classList.remove('active'); }
function openBadges(user) {
    if (!user) return;
    let m = document.getElementById('badges-modal');
    if (!m) {
        m = mkEl('div', 'modal'); m.id = 'badges-modal';
        m.innerHTML = '<div class="modal-content" style="max-width:420px; height:auto; max-height:90vh;"><div class="modal-header"><h2 id="badges-title"></h2><i class="fas fa-times" id="close-badges-modal"></i></div><div class="modal-body" id="badges-body"></div></div>';
        document.body.appendChild(m);
        m.querySelector('#close-badges-modal').addEventListener('click', closeBadgesModal);
        m.addEventListener('click', (e) => { if (e.target === m) closeBadgesModal(); });
    }
    const st = user.stats || {};
    const isMe = currentUserData && user.uid === currentUserData.uid;
    m.querySelector('#badges-title').textContent = '🏅 Insignias de ' + (isMe ? 'ti' : getDisplayName(user));
    const body = m.querySelector('#badges-body');
    body.innerHTML = '';
    const sum = mkEl('div', 'badge-summary');
    sum.appendChild(mkEl('div', 'badge-sum-item', '🏆 ' + (st.wins || 0) + ' victorias'));
    sum.appendChild(mkEl('div', 'badge-sum-item', '🔥 Racha: ' + currentStreak(st) + (currentStreak(st) === 1 ? ' día' : ' días')));
    sum.appendChild(mkEl('div', 'badge-sum-item', '⭐ Mejor racha: ' + ((st.streak && st.streak.best) || 0)));
    body.appendChild(sum);
    const grid = mkEl('div', 'badge-grid');
    BADGES.forEach(b => {
        const got = b.test(st);
        const c = mkEl('div', 'badge-card' + (got ? ' earned' : ' locked'));
        c.dataset.badge = b.id;
        c.appendChild(mkEl('div', 'badge-icon', b.icon));
        c.appendChild(mkEl('div', 'badge-name', b.name));
        c.appendChild(mkEl('div', 'badge-need', got ? '¡Conseguida!' : b.need));
        grid.appendChild(c);
    });
    body.appendChild(grid);
    m.classList.add('active');
}

// ───── Mensajes destacados ⭐ ─────
function starredMap() { return (currentUserData && currentUserData.starred) || {}; }
function isStarredMsg(id) { return !!starredMap()[id]; }
function msgChatKey(msg) {
    if (msg.groupId) return msg.groupId;
    const me = auth.currentUser.uid;
    return msg.senderId === me ? msg.receiverId : msg.senderId;
}
async function toggleStar(msg) {
    if (!auth.currentUser || !currentUserData || !msg) return;
    const map = Object.assign({}, starredMap());
    const ref = db.collection('users').doc(auth.currentUser.uid);
    try {
        if (map[msg.id]) {
            delete map[msg.id];
            currentUserData.starred = map;
            renderMessages();
            await ref.update({ ['starred.' + msg.id]: firebase.firestore.FieldValue.delete() });
            showToast('Ya no está destacado', 2000);
        } else {
            if (Object.keys(map).length >= 60) { showToast('Ya tienes 60 mensajes destacados. Quita alguno primero.', 3500); return; }
            const entry = { t: String(msg.text || '').slice(0, 200), f: msg.senderId, c: msgChatKey(msg), d: Date.now() };
            map[msg.id] = entry;
            currentUserData.starred = map;
            renderMessages();
            await ref.update({ ['starred.' + msg.id]: entry });
            showToast('⭐ Mensaje destacado', 2000);
        }
    } catch (e) { console.error('Error al destacar:', e); showToast('No se pudo destacar el mensaje.', 3000); }
}
function closeStarredModal() { const m = document.getElementById('starred-modal'); if (m) m.classList.remove('active'); }
function entityForChatKey(key) {
    if (!auth.currentUser) return null;
    if (key === auth.currentUser.uid) return selfNotesEntity();
    return allGroups.find(g => g.uid === key) || allUsers.find(u => u.uid === key) || null;
}
function openStarredModal() {
    let m = document.getElementById('starred-modal');
    if (!m) {
        m = mkEl('div', 'modal'); m.id = 'starred-modal';
        m.innerHTML = '<div class="modal-content" style="max-width:460px; height:auto; max-height:90vh;"><div class="modal-header"><h2>⭐ Mensajes destacados</h2><i class="fas fa-times" id="close-starred-modal"></i></div><div class="modal-body" id="starred-body"></div></div>';
        document.body.appendChild(m);
        m.querySelector('#close-starred-modal').addEventListener('click', closeStarredModal);
        m.addEventListener('click', (e) => { if (e.target === m) closeStarredModal(); });
    }
    const body = m.querySelector('#starred-body');
    body.innerHTML = '';
    const items = Object.keys(starredMap()).map(id => Object.assign({ id: id }, starredMap()[id])).sort((a, b) => (b.d || 0) - (a.d || 0));
    if (!items.length) {
        body.appendChild(mkEl('div', 'starred-empty', 'Todavía no has destacado nada. Mantén pulsado un mensaje (o clic derecho en el ordenador) y toca ⭐.'));
    }
    items.forEach(it => {
        const row = mkEl('div', 'starred-item');
        const ent = entityForChatKey(it.c);
        const chatName = ent ? (ent.isGroup ? ent.name : (ent.isSelfNotes ? 'Notas para mí' : getDisplayName(ent))) : 'Chat';
        const from = (auth.currentUser && it.f === auth.currentUser.uid) ? 'Tú' : (nameOfUid(it.f) || '');
        const head = mkEl('div', 'starred-head', from + ' · ' + chatName + ' · ' + new Date(it.d || 0).toLocaleDateString('es-ES'));
        const txt = mkEl('div', 'starred-text', it.t || '');
        const rm = mkEl('button', 'starred-remove', '✕'); rm.type = 'button'; rm.title = 'Quitar de destacados';
        rm.addEventListener('click', (e) => { e.stopPropagation(); toggleStar({ id: it.id }); setTimeout(openStarredModal, 50); });
        row.appendChild(head); row.appendChild(txt); row.appendChild(rm);
        row.addEventListener('click', () => {
            if (!ent) { showToast('Ese chat ya no está disponible.', 2500); return; }
            closeStarredModal(); if (aliasModal) aliasModal.classList.remove('active');
            openChatWith(ent);
            setTimeout(() => {
                const el = chatMessages.querySelector('.message[data-id="' + it.id + '"]');
                if (el) { el.scrollIntoView({ block: 'center', behavior: 'smooth' }); el.classList.add('flash-star'); setTimeout(() => el.classList.remove('flash-star'), 1800); }
                else showToast('Ese mensaje ya no está en el chat.', 2500);
            }, 350);
        });
        body.appendChild(row);
    });
    m.classList.add('active');
}

// ───── Instalar como app (PWA) ─────
let deferredInstallPrompt = null;
function updateInstallUi() {
    const btn = document.getElementById('btn-install-app');
    const hint = document.getElementById('install-hint');
    const standalone = (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) || window.navigator.standalone === true;
    if (!btn || !hint) return;
    if (standalone) { btn.style.display = 'none'; hint.textContent = '✅ Ya estás usando ChatSEK como app.'; return; }
    btn.style.display = deferredInstallPrompt ? '' : 'none';
    const ios = /iphone|ipad|ipod/i.test(navigator.userAgent || '');
    hint.textContent = deferredInstallPrompt ? 'Instálala para abrirla con su icono, a pantalla completa.'
        : (ios ? 'En iPhone/iPad: pulsa el botón Compartir y luego «Añadir a pantalla de inicio».'
            : 'En Chrome: menú ⋮ → «Instalar ChatSEK» (o «Añadir a pantalla de inicio» en el móvil).');
}
window.addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); deferredInstallPrompt = e; updateInstallUi(); });
window.addEventListener('appinstalled', () => { deferredInstallPrompt = null; updateInstallUi(); showToast('✅ ChatSEK instalada', 3000); });
if ('serviceWorker' in navigator && location.protocol === 'https:') {
    window.addEventListener('load', () => { navigator.serviceWorker.register('sw.js').catch(() => { }); });
}
(function setupExtras426() {
    const on = (id, fn) => { const el = document.getElementById(id); if (el) el.addEventListener('click', fn); };
    on('btn-open-starred', () => openStarredModal());
    on('btn-open-badges', () => openBadges(currentUserData));
    on('btn-install-app', async () => {
        if (!deferredInstallPrompt) return;
        try { deferredInstallPrompt.prompt(); await deferredInstallPrompt.userChoice; } catch (e) { }
        deferredInstallPrompt = null; updateInstallUi();
    });
    if (typeof btnEditAlias !== 'undefined' && btnEditAlias) btnEditAlias.addEventListener('click', updateInstallUi);
    // Tocar la foto o el nombre del chat abierto = ver sus insignias
    const openFromHeader = () => {
        if (!activeChatUser || activeChatUser.isGroup) return;
        openBadges(activeChatUser.isSelfNotes ? currentUserData : activeChatUser);
    };
    const hi = document.getElementById('active-contact-img'); if (hi) { hi.style.cursor = 'pointer'; hi.addEventListener('click', openFromHeader); }
    const hn = document.getElementById('active-contact-name'); if (hn) { hn.style.cursor = 'pointer'; hn.addEventListener('click', openFromHeader); }
})();

// ───── Pantalla de dibujo ─────
const DRAW_W = 400, DRAW_H = 300, DRAW_TRIES = 3, DRAW_MAX_CHARS = 100000;
const DRAW_COLORS = ['#1e293b', '#ef4444', '#f97316', '#facc15', '#22c55e', '#3b82f6', '#a855f7', '#ffffff'];
const DRAW_WIDTHS = [3, 7, 14];
const DRAW_WORDS = ['casa', 'sol', 'luna', 'estrella', 'árbol', 'flor', 'gato', 'perro', 'pez', 'pájaro', 'coche', 'bicicleta', 'avión', 'barco', 'cohete', 'pelota', 'helado', 'pizza', 'manzana', 'plátano', 'corazón', 'nube', 'lluvia', 'montaña', 'playa', 'mariposa', 'tortuga', 'elefante', 'jirafa', 'robot', 'dinosaurio', 'castillo', 'dragón', 'payaso', 'guitarra', 'reloj', 'gafas', 'zapato', 'sombrero', 'paraguas', 'llave', 'libro', 'lápiz', 'mochila', 'tren', 'autobús', 'fantasma', 'corona', 'espada', 'serpiente', 'araña', 'caracol', 'cangrejo', 'pingüino', 'conejo', 'vaca', 'ratón', 'tiburón'];
function pickDrawWords(n) { return pickN(DRAW_WORDS.length, n).map(i => DRAW_WORDS[i]); }
function parseStrokePts(s) {
    const a = String(s || '').split(',').map(Number); const pts = [];
    for (let i = 0; i + 1 < a.length; i += 2) if (isFinite(a[i]) && isFinite(a[i + 1])) pts.push([a[i], a[i + 1]]);
    return pts;
}
function drawStrokesOn(canvas, strokes) {
    const ctx = canvas.getContext && canvas.getContext('2d');
    if (!ctx) return;
    ctx.fillStyle = '#ffffff'; ctx.fillRect(0, 0, DRAW_W, DRAW_H);
    ctx.lineCap = 'round'; ctx.lineJoin = 'round';
    (strokes || []).forEach(st => {
        const pts = parseStrokePts(st.p); if (!pts.length) return;
        const col = DRAW_COLORS[st.c] || '#1e293b', w = DRAW_WIDTHS[st.w] || 7;
        ctx.strokeStyle = col; ctx.fillStyle = col; ctx.lineWidth = w;
        if (pts.length === 1) { ctx.beginPath(); ctx.arc(pts[0][0], pts[0][1], w / 2, 0, Math.PI * 2); ctx.fill(); return; }
        ctx.beginPath(); ctx.moveTo(pts[0][0], pts[0][1]);
        for (let i = 1; i < pts.length; i++) ctx.lineTo(pts[i][0], pts[i][1]);
        ctx.stroke();
    });
}
function closeDrawPad() { const o = document.getElementById('draw-pad'); if (o) o.remove(); }
function openDrawPad(word) {
    closeDrawPad();
    const ov = mkEl('div'); ov.id = 'draw-pad';
    ov.innerHTML = '<div class="local-game-card"><div class="local-game-head"><h3>🎨 Dibuja: <span id="draw-pad-word"></span></h3><button type="button" id="draw-pad-close" title="Cerrar">✕</button></div><div id="draw-pad-body" class="fs-body"></div></div>';
    document.body.appendChild(ov);
    ov.querySelector('#draw-pad-word').textContent = String(word).toUpperCase();
    ov.querySelector('#draw-pad-close').addEventListener('click', closeDrawPad);
    const body = ov.querySelector('#draw-pad-body');
    body.appendChild(mkEl('div', 'game-players', 'Dibuja sin escribir letras ni números. ' + (activeChatUser ? getDisplayName(activeChatUser) : 'Tu amigo') + ' tendrá ' + DRAW_TRIES + ' intentos para adivinarlo.'));
    const cv = mkEl('canvas', 'draw-canvas'); cv.width = DRAW_W; cv.height = DRAW_H;
    body.appendChild(cv);
    const strokes = []; let cur = null, color = 0, width = 1;
    const redraw = () => drawStrokesOn(cv, cur ? strokes.concat([{ c: cur.c, w: cur.w, p: cur.pts.join(',') }]) : strokes);
    const pos = (e) => {
        const r = cv.getBoundingClientRect();
        const x = Math.max(0, Math.min(DRAW_W, Math.round((e.clientX - r.left) * DRAW_W / (r.width || DRAW_W))));
        const y = Math.max(0, Math.min(DRAW_H, Math.round((e.clientY - r.top) * DRAW_H / (r.height || DRAW_H))));
        return [x, y];
    };
    const total = () => strokes.reduce((n, s) => n + s.p.length, 0);
    cv.addEventListener('pointerdown', (e) => {
        e.preventDefault();
        try { cv.setPointerCapture(e.pointerId); } catch (er) { }
        const p = pos(e); cur = { c: color, w: width, pts: [p[0], p[1]] }; redraw();
    });
    cv.addEventListener('pointermove', (e) => {
        if (!cur) return; e.preventDefault();
        const p = pos(e), n = cur.pts.length;
        if (n >= 1200) return;
        if (Math.abs(p[0] - cur.pts[n - 2]) + Math.abs(p[1] - cur.pts[n - 1]) < 3) return;
        cur.pts.push(p[0], p[1]); redraw();
    });
    const end = () => {
        if (!cur) return;
        const s = { c: cur.c, w: cur.w, p: cur.pts.join(',') }; cur = null;
        if (total() + s.p.length > DRAW_MAX_CHARS) { showToast('¡Demasiado detalle! Borra algo o deshaz.', 3000); redraw(); return; }
        strokes.push(s); redraw();
    };
    cv.addEventListener('pointerup', end); cv.addEventListener('pointercancel', end);
    const colors = mkEl('div', 'draw-colors');
    DRAW_COLORS.forEach((c, i) => {
        const b = mkEl('button', 'draw-color' + (i === 0 ? ' sel' : '')); b.type = 'button'; b.style.background = c; b.dataset.color = String(i);
        b.title = i === DRAW_COLORS.length - 1 ? 'Goma de borrar' : 'Color';
        if (i === DRAW_COLORS.length - 1) b.textContent = '🧽';
        b.addEventListener('click', () => { color = i; colors.querySelectorAll('.draw-color').forEach(x => x.classList.remove('sel')); b.classList.add('sel'); });
        colors.appendChild(b);
    });
    body.appendChild(colors);
    const widths = mkEl('div', 'draw-widths');
    DRAW_WIDTHS.forEach((w, i) => {
        const b = mkEl('button', 'draw-width' + (i === 1 ? ' sel' : '')); b.type = 'button'; b.dataset.width = String(i);
        const dot = mkEl('span', 'draw-dot'); dot.style.width = dot.style.height = (6 + i * 7) + 'px'; b.appendChild(dot);
        b.addEventListener('click', () => { width = i; widths.querySelectorAll('.draw-width').forEach(x => x.classList.remove('sel')); b.classList.add('sel'); });
        widths.appendChild(b);
    });
    body.appendChild(widths);
    const act = mkEl('div', 'draw-actions');
    const undo = mkEl('button', 'draw-act', '↶ Deshacer'); undo.type = 'button'; undo.addEventListener('click', () => { strokes.pop(); redraw(); });
    const clear = mkEl('button', 'draw-act', '🗑 Borrar todo'); clear.type = 'button'; clear.addEventListener('click', () => { strokes.length = 0; redraw(); });
    const send = mkEl('button', 'btn-login draw-send', '✅ Enviar dibujo'); send.type = 'button';
    send.addEventListener('click', () => {
        if (!strokes.length) { showToast('¡Dibuja algo primero!', 2500); return; }
        closeDrawPad();
        createGame('draw', { word: String(word), strokes: strokes.map(s => ({ c: s.c, w: s.w, p: s.p })) });
    });
    act.appendChild(undo); act.appendChild(clear); body.appendChild(act); body.appendChild(send);
    redraw();
    ov.style.display = 'flex';
}
function renderDrawSetup(body, title) {
    title.textContent = '🎨 Dibujar y adivinar';
    const box = mkEl('div', 'game-choices');
    box.appendChild(mkEl('div', 'game-mode-note', 'Elige qué vas a dibujar. ¡No se lo digas a ' + getDisplayName(activeChatUser) + '!'));
    if (!gameMenu.drawChoices) gameMenu.drawChoices = pickDrawWords(3);
    gameMenu.drawChoices.forEach(w => {
        const b = mkEl('button', 'game-choice draw-word-choice'); b.type = 'button'; b.dataset.word = w;
        b.appendChild(mkEl('span', 'gc-icon', '✏️'));
        b.appendChild(document.createTextNode(' ' + w.toUpperCase()));
        b.addEventListener('click', () => { gameMenu.drawChoices = null; closeGameMenu(); openDrawPad(w); });
        box.appendChild(b);
    });
    const more = mkEl('button', 'game-back draw-more', '🔄 Otras palabras'); more.type = 'button';
    more.addEventListener('click', () => { gameMenu.drawChoices = null; renderGameMenu(); });
    box.appendChild(more);
    const back = mkEl('button', 'game-back'); back.type = 'button'; back.textContent = '← Atrás';
    back.addEventListener('click', () => { gameMenu.step = 'mode'; gameMenu.drawChoices = null; renderGameMenu(); });
    box.appendChild(back);
    body.appendChild(box);
}

// ───── Datos: memoria, sopa de letras, preguntas ─────
const MEM_EMOJIS = ['🐶', '🐱', '🦊', '🐼', '🐸', '🦁', '🐵', '🐙', '🍎', '🍕', '⚽', '🚀', '🌈', '🎸', '🍩', '🦄'];
const MEM_PAIRS = 8;
function newMemDeck() {
    const ids = shuffled(Array.from({ length: MEM_EMOJIS.length }, (_, i) => i)).slice(0, MEM_PAIRS);
    return shuffled(ids.concat(ids));
}
const WS_SIZE = 10, WS_WORDS = 6;
const WS_DIRS = [[1, 0], [0, 1], [1, 1]];
function genWordSearch(seed) {
    const rnd = mulberry32(seed >>> 0);
    const cat = HANG_CATS[Math.floor(rnd() * HANG_CATS.length)];
    const pool = shuffled(cat.words.filter(w => w.length >= 4 && w.length <= 8), rnd);
    const grid = new Array(WS_SIZE * WS_SIZE).fill('');
    const placed = [];
    for (let k = 0; k < pool.length && placed.length < WS_WORDS; k++) {
        const w = pool[k];
        for (let attempt = 0; attempt < 80; attempt++) {
            const d = WS_DIRS[Math.floor(rnd() * WS_DIRS.length)];
            const maxX = WS_SIZE - (d[0] ? w.length : 1), maxY = WS_SIZE - (d[1] ? w.length : 1);
            const x = Math.floor(rnd() * (maxX + 1)), y = Math.floor(rnd() * (maxY + 1));
            let okp = true;
            for (let i = 0; i < w.length; i++) {
                const c = grid[(y + d[1] * i) * WS_SIZE + (x + d[0] * i)];
                if (c !== '' && c !== w[i]) { okp = false; break; }
            }
            if (!okp) continue;
            for (let i = 0; i < w.length; i++) grid[(y + d[1] * i) * WS_SIZE + (x + d[0] * i)] = w[i];
            placed.push({ w: w, x: x, y: y, dx: d[0], dy: d[1] });
            break;
        }
    }
    const L = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    for (let i = 0; i < grid.length; i++) if (grid[i] === '') grid[i] = L[Math.floor(rnd() * 26)];
    return { cat: cat, words: placed.map(p => p.w), pos: placed, grid: grid };
}
function wsLineWord(puz, i1, i2) {
    const x1 = i1 % WS_SIZE, y1 = Math.floor(i1 / WS_SIZE), x2 = i2 % WS_SIZE, y2 = Math.floor(i2 / WS_SIZE);
    const dx = x2 - x1, dy = y2 - y1;
    if (!(dx === 0 || dy === 0 || Math.abs(dx) === Math.abs(dy))) return null;
    const len = Math.max(Math.abs(dx), Math.abs(dy)) + 1;
    const sx = Math.sign(dx), sy = Math.sign(dy);
    let s = ''; const cells = [];
    for (let i = 0; i < len; i++) { const idx = (y1 + sy * i) * WS_SIZE + (x1 + sx * i); s += puz.grid[idx]; cells.push(idx); }
    return { s: s, cells: cells };
}
function wsFindWord(puz, i1, i2) {
    if (i1 === i2) return -1;
    const lw = wsLineWord(puz, i1, i2); if (!lw) return -1;
    const rev = lw.s.split('').reverse().join('');
    return puz.words.findIndex(w => w === lw.s || w === rev);
}
function wsCellsOfWord(puz, i) {
    const p = puz.pos[i]; const out = [];
    for (let k = 0; k < p.w.length; k++) out.push((p.y + p.dy * k) * WS_SIZE + (p.x + p.dx * k));
    return out;
}
// owners: array por palabra: '', 'me' o 'other'
function wsRender(container, puz, owners, selIdx, onCell) {
    const grid = mkEl('div', 'ws-grid');
    const cls = new Array(puz.grid.length).fill('');
    owners.forEach((o, i) => { if (o) wsCellsOfWord(puz, i).forEach(c => { cls[c] = o === 'me' ? ' f-me' : ' f-other'; }); });
    puz.grid.forEach((ch, i) => {
        const b = mkEl('button', 'ws-cell' + cls[i] + (selIdx === i ? ' sel' : ''), ch);
        b.type = 'button'; b.dataset.i = String(i);
        b.addEventListener('click', (e) => { e.stopPropagation(); onCell(i); });
        grid.appendChild(b);
    });
    container.appendChild(grid);
    const list = mkEl('div', 'ws-words');
    puz.words.forEach((w, i) => list.appendChild(mkEl('span', 'ws-word' + (owners[i] ? (owners[i] === 'me' ? ' f-me' : ' f-other') : ''), (owners[i] ? '✔ ' : '') + w)));
    container.appendChild(list);
}
const WYR_BANK = [
    ['Poder volar', 'Ser invisible'], ['Vivir en la playa', 'Vivir en la montaña'], ['Comer pizza siempre', 'Comer helado siempre'],
    ['Tener un perro', 'Tener un gato'], ['Ser muy rápido', 'Ser muy fuerte'], ['Viajar al espacio', 'Viajar al fondo del mar'],
    ['Hablar con los animales', 'Hablar todos los idiomas'], ['Verano todo el año', 'Invierno todo el año'],
    ['Videojuegos sin parar', 'Deporte sin parar'], ['Ser famoso', 'Ser millonario'], ['No tener deberes nunca', 'No tener exámenes nunca'],
    ['Un día en un parque de atracciones', 'Un día en la piscina'], ['Un robot de mascota', 'Un dinosaurio de mascota'],
    ['Dormir hasta tarde', 'Levantarte pronto para jugar'], ['Vivir en un castillo', 'Vivir en una casa en un árbol'],
    ['Chocolate', 'Caramelos'], ['Superfuerza', 'Superinteligencia'], ['Ver una peli en el cine', 'Ver una peli en casa con manta'],
    ['Ser un héroe', 'Ser un inventor'], ['Cumple con tarta gigante', 'Cumple con regalo gigante'],
    ['Un amigo muy gracioso', 'Un amigo muy listo'], ['Tocar la guitarra', 'Tocar el piano'], ['Que nieve todos los días', 'Que haga sol todos los días'],
    ['Parar el tiempo', 'Volver atrás en el tiempo'], ['Un día sin móvil', 'Un día sin tele'], ['Jugar al fútbol', 'Jugar al baloncesto'],
    ['Comer solo pasta', 'Comer solo arroz'], ['Una mochila mágica', 'Unas zapatillas mágicas'], ['Ser mayor ya', 'Ser niño siempre'],
    ['Una piscina en casa', 'Un cine en casa']
];
const SNT_BANK = [
    '¿Te gustan las verduras?', '¿Has soñado que volabas?', '¿Te daría miedo dormir solo en una casa enorme?', '¿Has comido pizza con piña?',
    '¿Te gustaría vivir en la Luna?', '¿Has gastado una broma a alguien?', '¿Te has quedado dormido en clase?', '¿Te gusta madrugar los fines de semana?',
    '¿Tienes una mascota?', '¿Te gustaría tener un superpoder?', '¿Has ganado alguna vez un concurso?', '¿Has visto una estrella fugaz?',
    '¿Te gusta bailar?', '¿Te da miedo la oscuridad?', '¿Te gustaría ser youtuber?', '¿Has perdido algo importante?', '¿Has llorado viendo una peli?',
    '¿Has hecho trampas jugando?', '¿Te gustaría viajar a otro país?', '¿Sabes nadar?', '¿Has ido de acampada?', '¿Cantas en la ducha?',
    '¿Has hablado en sueños?', '¿Te gusta leer?', '¿Has tenido hipo en un momento muy serio?', '¿Te gustaría tener un robot en casa?',
    '¿Has subido a un árbol?', '¿Te ríes cuando no debes?', '¿Has comido algo que te daba asco?', '¿Te gustaría ser astronauta?'
];
const SNT_OPTIONS = ['✅ Sí', '❌ No', '🤷 Tal vez', '🚫 Nunca'];
const DUO_ROUNDS = 5;
function duoBank(kind) { return kind === 'wyr' ? WYR_BANK : SNT_BANK; }
function duoQuestion(kind, qIdx) {
    if (kind === 'wyr') { const p = WYR_BANK[qIdx]; return { text: '¿Qué prefieres?', options: [p[0], p[1]] }; }
    return { text: SNT_BANK[qIdx], options: SNT_OPTIONS };
}
function duoMatches(a, b) { let n = 0; for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] === b[i]) n++; return n; }
function duoVerdict(n, total) {
    if (n >= total - 1) return '🤝 ¡Sois almas gemelas!';
    if (n >= Math.ceil(total / 2)) return '😄 Os parecéis bastante';
    return '😆 ¡Sois muy diferentes!';
}
function duoRows(container, kind, qs, ansA, ansB, nameA, nameB) {
    const list = mkEl('div', 'duo-rows');
    qs.forEach((qi, i) => {
        const q = duoQuestion(kind, qi);
        const a = Number(String(ansA)[i]), b = Number(String(ansB)[i]);
        const row = mkEl('div', 'duo-row' + (a === b ? ' same' : ' diff'));
        row.appendChild(mkEl('div', 'duo-q', (i + 1) + '. ' + (kind === 'wyr' ? (q.options[0] + '  o  ' + q.options[1]) : q.text)));
        row.appendChild(mkEl('div', 'duo-a', nameA + ': ' + q.options[a] + '  ·  ' + nameB + ': ' + q.options[b] + '  ' + (a === b ? '🟰' : '✖')));
        list.appendChild(row);
    });
    container.appendChild(list);
}

// ───── Juegos en el chat (nuevos) ─────
function makeGame426(kind, opts, me, other) {
    if (kind === 'draw') return { text: '🎮 Dibujar y adivinar', game: { kind: 'draw', setter: me, guesser: other, word: String(opts.word || ''), strokes: opts.strokes || [], guesses: [], status: 'playing' } };
    if (kind === 'mem') return { text: '🎮 Memoria', game: { kind: 'mem', a: me, b: other, deck: newMemDeck(), matched: '-'.repeat(MEM_PAIRS * 2), open: [], turn: me, status: 'playing' } };
    if (kind === 'ws') return { text: '🎮 Sopa de letras', game: { kind: 'ws', a: me, b: other, seed: Math.floor(Math.random() * 2000000000) + 1, claims: {}, status: 'playing' } };
    if (kind === 'wyr') return { text: '🎮 ¿Qué prefieres?', game: { kind: 'wyr', a: me, b: other, qs: pickN(WYR_BANK.length, DUO_ROUNDS), ans: {}, status: 'playing' } };
    if (kind === 'snt') return { text: '🎮 Sí, no, tal vez o nunca', game: { kind: 'snt', a: me, b: other, qs: pickN(SNT_BANK.length, DUO_ROUNDS), ans: {}, status: 'playing' } };
    return null;
}
function gameRematch426(msg) {
    const g = msg.game;
    if (g.kind === 'draw') { openGameMenu('draw'); if (canSendGame()) { gameMenu.step = 'setup'; renderGameMenu(); } return; }
    const swapped = (g.kind === 'mem' || g.kind === 'ws' || g.kind === 'wyr' || g.kind === 'snt') ? makeGame426(g.kind, {}, g.b, g.a) : null;
    if (swapped) return sendMessage(swapped.text, 'game', false, { game: swapped.game });
}
async function updateGameFields(msgId, fields) {
    try { await db.collection('messages').doc(msgId).update(fields); recordPlayed(msgIdKind(msgId)); }
    catch (e) { console.error('Error en el juego:', e); showToast('No se pudo jugar. Inténtalo otra vez.', 3000); }
}
function msgIdKind(msgId) { const m = allMessages.find(x => x.id === msgId); return m && m.game ? m.game.kind : ''; }

async function playDraw(msgId, raw) {
    const m = findGameMsg(msgId, 'draw'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid;
    const prev = Array.isArray(g.guesses) ? g.guesses : [];
    const guess = normLetters(raw);
    if (g.status !== 'playing' || g.guesser !== me || !guess || guess.length > 20 || prev.indexOf(guess) !== -1 || prev.length >= DRAW_TRIES) return;
    if (hasProfanity(String(raw))) { showToast('Esa palabra no está permitida.', 2500); return; }
    const guesses = prev.concat([guess]);
    const f = { 'game.guesses': guesses };
    if (guess === normLetters(g.word)) f['game.status'] = 'won';
    else if (guesses.length >= DRAW_TRIES) f['game.status'] = 'lost';
    await updateGameFields(msgId, f);
}
async function playMem(msgId, idx) {
    const m = findGameMsg(msgId, 'mem'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid;
    if (g.status !== 'playing' || g.turn !== me || !(idx >= 0 && idx < g.deck.length) || g.matched[idx] !== '-') return;
    let open = Array.isArray(g.open) ? g.open.slice() : [];
    if (open.length >= 2) open = [];
    if (open.indexOf(idx) !== -1) return;
    open.push(idx);
    if (open.length === 1) { await updateGameFields(msgId, { 'game.open': open }); return; }
    const other = me === g.a ? g.b : g.a;
    if (g.deck[open[0]] === g.deck[open[1]]) {
        const ch = me === g.a ? 'a' : 'b';
        const arr = g.matched.split(''); arr[open[0]] = ch; arr[open[1]] = ch;
        const matched = arr.join('');
        const f = { 'game.open': [], 'game.matched': matched };
        if (matched.indexOf('-') === -1) {
            const na = matched.split('a').length - 1, nb = matched.split('b').length - 1;
            f['game.status'] = na === nb ? 'draw' : 'won';
            f['game.winner'] = na === nb ? '' : (na > nb ? g.a : g.b);
        }
        await updateGameFields(msgId, f);
    } else {
        await updateGameFields(msgId, { 'game.open': open, 'game.turn': other });
    }
}
async function playWs(msgId, wordIdx) {
    const m = findGameMsg(msgId, 'ws'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid;
    const puz = genWordSearch(g.seed), claims = g.claims || {};
    if (g.status !== 'playing' || (me !== g.a && me !== g.b) || !(wordIdx >= 0 && wordIdx < puz.words.length) || claims[String(wordIdx)]) return;
    const f = { ['game.claims.' + wordIdx]: me };
    const done = Object.keys(claims).length + 1 >= puz.words.length;
    if (done) f['game.status'] = 'done';
    await updateGameFields(msgId, f);
}
async function playDuo(msgId, opt) {
    const m = allMessages.find(x => x.id === msgId);
    if (!m || !m.game || (m.game.kind !== 'wyr' && m.game.kind !== 'snt') || !auth.currentUser) return;
    const g = m.game, me = auth.currentUser.uid;
    const max = g.kind === 'wyr' ? 2 : 4;
    if ((me !== g.a && me !== g.b) || !(opt >= 0 && opt < max)) return;
    const mine = String((g.ans || {})[me] || '');
    if (mine.length >= g.qs.length) return;
    await updateGameFields(msgId, { ['game.ans.' + me]: mine + String(opt) });
}

function buildGameBox426(box, msg) {
    const g = msg.game, me = auth.currentUser.uid, full = box.dataset.full === '1';
    if (g.kind === 'draw') {
        const iSet = me === g.setter, iGuess = me === g.guesser;
        const guesses = Array.isArray(g.guesses) ? g.guesses : [];
        box.appendChild(mkEl('div', 'game-title', '🎨 Dibujar y adivinar'));
        box.appendChild(mkEl('div', 'game-players', iSet ? ('Tu dibujo: ' + String(g.word).toUpperCase()) : (nameOfUid(g.setter) + ' ha dibujado algo')));
        const cv = mkEl('canvas', 'draw-view'); cv.width = DRAW_W; cv.height = DRAW_H;
        box.appendChild(cv); drawStrokesOn(cv, g.strokes);
        if (g.status === 'playing') box.appendChild(mkEl('div', 'draw-hint', 'Palabra de ' + normLetters(g.word).length + ' letras: ' + normLetters(g.word).split('').map(() => '_').join(' ')));
        if (guesses.length) {
            const list = mkEl('div', 'guess-list');
            guesses.forEach(x => list.appendChild(mkEl('div', 'guess-row', (x === normLetters(g.word) ? '✅ ' : '❌ ') + x)));
            box.appendChild(list);
        }
        if (g.status === 'playing' && iGuess) {
            if (full) {
                const row = mkEl('div', 'guess-input-row');
                const inp = mkEl('input', 'draw-guess-input'); inp.type = 'text'; inp.maxLength = 20; inp.placeholder = '¿Qué es?'; inp.autocomplete = 'off';
                const go = mkEl('button', 'guess-go', 'Probar'); go.type = 'button';
                const send = () => { if (inp.value.trim()) playDraw(msg.id, inp.value); };
                go.addEventListener('click', (e) => { e.stopPropagation(); send(); });
                inp.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); e.stopPropagation(); send(); } });
                row.appendChild(inp); row.appendChild(go); box.appendChild(row);
            } else box.appendChild(mkEl('div', 'game-mode-note', 'Pulsa «Pantalla completa» para ver el dibujo grande y adivinar.'));
        }
        let status;
        if (g.status === 'playing') status = iGuess ? ('👉 Intento ' + (guesses.length + 1) + ' de ' + DRAW_TRIES) : '⏳ ' + nameOfUid(g.guesser) + ' está adivinando…';
        else if (g.status === 'won') status = iGuess ? '🎉 ¡Lo adivinaste!' : '😮 ' + nameOfUid(g.guesser) + ' lo adivinó';
        else status = iGuess ? '😅 No lo adivinaste: era ' + String(g.word).toUpperCase() : '🎉 ¡Nadie lo adivinó!';
        box.appendChild(mkEl('div', 'game-status', status));
        trackGameResult(msg, g.status === 'playing' ? 'playing' : 'finished', g.status === 'won' ? g.guesser : (g.status === 'lost' ? g.setter : ''));
        if (g.status !== 'playing') box.appendChild(rematchBtn(msg, '🔁 Ahora dibujo yo'));
        return;
    }
    if (g.kind === 'mem') {
        const na = g.matched.split('a').length - 1, nb = g.matched.split('b').length - 1;
        box.appendChild(mkEl('div', 'game-title', '🃏 Memoria'));
        box.appendChild(mkEl('div', 'game-players', nameOfUid(g.a) + ' (azul) ' + na + '  ·  ' + nameOfUid(g.b) + ' (naranja) ' + nb));
        const open = Array.isArray(g.open) ? g.open : [];
        const canPlay = g.status === 'playing' && g.turn === me;
        const grid = mkEl('div', 'mem-grid');
        g.deck.forEach((e, i) => {
            const owner = g.matched[i];
            const up = owner !== '-' || open.indexOf(i) !== -1;
            const b = mkEl('button', 'mem-card' + (up ? ' up' : '') + (owner === 'a' ? ' m-a' : owner === 'b' ? ' m-b' : ''), up ? MEM_EMOJIS[e] : '❓');
            b.type = 'button'; b.dataset.i = String(i);
            b.disabled = !(canPlay && owner === '-');
            b.addEventListener('click', (ev) => { ev.stopPropagation(); playMem(msg.id, i); });
            grid.appendChild(b);
        });
        box.appendChild(grid);
        let status;
        if (g.status === 'playing') {
            status = g.turn === me ? '👉 Te toca (da la vuelta a 2 cartas)' : '⏳ Turno de ' + nameOfUid(g.turn);
            if (open.length === 2) status += ' · no eran pareja';
        } else if (g.status === 'draw') status = '🤝 Empate';
        else status = g.winner === me ? '🎉 ¡Ganaste!' : '😅 Ganó ' + nameOfUid(g.winner);
        box.appendChild(mkEl('div', 'game-status', status));
        trackGameResult(msg, g.status === 'playing' ? 'playing' : 'finished', g.status === 'won' ? g.winner : '');
        if (g.status !== 'playing') box.appendChild(rematchBtn(msg));
        return;
    }
    if (g.kind === 'ws') {
        const puz = genWordSearch(g.seed), claims = g.claims || {};
        const owners = puz.words.map((w, i) => claims[String(i)] ? (claims[String(i)] === me ? 'me' : 'other') : '');
        const mine = owners.filter(o => o === 'me').length, theirs = owners.filter(o => o === 'other').length;
        const other = me === g.a ? g.b : g.a;
        box.appendChild(mkEl('div', 'game-title', '🔎 Sopa de letras · ' + puz.cat.icon + ' ' + puz.cat.name));
        box.appendChild(mkEl('div', 'game-players', 'Tú ' + mine + '  ·  ' + nameOfUid(other) + ' ' + theirs + '  (de ' + puz.words.length + ')'));
        const key = msg.id;
        const sel = wsSel[key] === undefined ? null : wsSel[key];
        const playing = g.status === 'playing' && (me === g.a || me === g.b);
        wsRender(box, puz, owners, sel, (i) => {
            if (!playing) return;
            if (sel === null) { wsSel[key] = i; buildGameBox(box, msg); return; }
            if (sel === i) { delete wsSel[key]; buildGameBox(box, msg); return; }
            const w = wsFindWord(puz, sel, i); delete wsSel[key];
            if (w >= 0 && !claims[String(w)]) playWs(msg.id, w); else { showToast(w >= 0 ? 'Esa palabra ya la encontraron.' : 'Esas letras no forman una palabra de la lista.', 1800); buildGameBox(box, msg); }
        });
        let status;
        if (g.status === 'playing') status = sel === null ? '👆 Toca la primera y la última letra de una palabra' : '👆 Ahora toca la última letra';
        else if (mine === theirs) status = '🤝 Empate';
        else status = mine > theirs ? '🎉 ¡Ganaste!' : '😅 Ganó ' + nameOfUid(other);
        box.appendChild(mkEl('div', 'game-status', status));
        trackGameResult(msg, g.status === 'playing' ? 'playing' : 'finished', g.status === 'playing' ? '' : (mine === theirs ? '' : (mine > theirs ? me : other)));
        if (g.status !== 'playing') box.appendChild(rematchBtn(msg));
        return;
    }
    // ¿Qué prefieres? / Sí, no, tal vez o nunca
    const qs = Array.isArray(g.qs) ? g.qs : [];
    const ans = g.ans || {};
    const iPlay = me === g.a || me === g.b;
    const mineStr = String(ans[me] || '');
    const bothDone = [g.a, g.b].every(u => String(ans[u] || '').length >= qs.length);
    box.appendChild(mkEl('div', 'game-title', (g.kind === 'wyr' ? '🤔 ¿Qué prefieres?' : '🎭 Sí, no, tal vez o nunca')));
    box.appendChild(mkEl('div', 'game-players', nameOfUid(g.a) + '  y  ' + nameOfUid(g.b)));
    if (bothDone) {
        duoRows(box, g.kind, qs, ans[g.a], ans[g.b], nameOfUid(g.a), nameOfUid(g.b));
        const n = duoMatches(String(ans[g.a]), String(ans[g.b]));
        box.appendChild(mkEl('div', 'game-status', 'Coincidís en ' + n + ' de ' + qs.length + ' · ' + duoVerdict(n, qs.length)));
        trackGameResult(msg, 'finished', '');
        box.appendChild(rematchBtn(msg, '🔁 Otra ronda'));
        return;
    }
    trackGameResult(msg, 'playing', '');
    if (iPlay && mineStr.length < qs.length) {
        const qd = duoQuestion(g.kind, qs[mineStr.length]);
        box.appendChild(mkEl('div', 'quiz-progress', 'Pregunta ' + (mineStr.length + 1) + ' de ' + qs.length));
        box.appendChild(mkEl('div', 'quiz-q', qd.text));
        const opts = mkEl('div', 'quiz-options');
        qd.options.forEach((t, i) => {
            const b = mkEl('button', 'quiz-opt', t); b.type = 'button';
            b.addEventListener('click', (e) => { e.stopPropagation(); playDuo(msg.id, i); });
            opts.appendChild(b);
        });
        box.appendChild(opts);
    } else if (iPlay) {
        const other = me === g.a ? g.b : g.a;
        box.appendChild(mkEl('div', 'game-status', '✅ Ya has contestado. ⏳ Esperando a ' + nameOfUid(other) + '…'));
    } else box.appendChild(mkEl('div', 'game-status', '⏳ Esperando a los jugadores…'));
}
const wsSel = {};

// ───── Contra la IA: memoria, sopa de letras, preguntas ─────
function localMem(body, laterRaw) {
    let gen = 0;
    const later = (fn, ms) => { const g = gen; laterRaw(() => { if (g === gen) fn(); }, ms); };
    const lv = levelSelect(() => start());
    let deck, matched, open, score, turn, busy, seen;
    const remember = () => ({ easy: 0.3, normal: 0.65, hard: 0.95 }[lv.get()] || 0.65);
    function start() { gen++; deck = newMemDeck(); matched = new Array(deck.length).fill(''); open = []; score = { me: 0, ai: 0 }; turn = 'me'; busy = false; seen = new Set(); draw(); }
    function finished() { return matched.every(x => x); }
    function draw() {
        body.innerHTML = '';
        body.appendChild(lv.row);
        body.appendChild(mkEl('div', 'game-players', 'Tú ' + score.me + '  ·  IA ' + score.ai));
        const grid = mkEl('div', 'mem-grid');
        deck.forEach((e, i) => {
            const up = matched[i] || open.indexOf(i) !== -1;
            const b = mkEl('button', 'mem-card' + (up ? ' up' : '') + (matched[i] === 'me' ? ' m-a' : matched[i] === 'ai' ? ' m-b' : ''), up ? MEM_EMOJIS[e] : '❓');
            b.type = 'button'; b.dataset.i = String(i); b.disabled = !!matched[i];
            b.addEventListener('click', () => flip(i));
            grid.appendChild(b);
        });
        body.appendChild(grid);
        if (finished()) {
            const won = score.me > score.ai;
            body.appendChild(mkEl('div', 'game-status', score.me === score.ai ? '🤝 Empate' : (won ? '🎉 ¡Ganaste!' : '😅 Ganó la IA')));
            body.appendChild(playAgainBtn(start));
        } else body.appendChild(mkEl('div', 'game-status', turn === 'me' ? '👉 Te toca' : '🤖 Turno de la IA…'));
    }
    function flip(i) {
        if (busy || turn !== 'me' || matched[i] || open.indexOf(i) !== -1 || open.length >= 2) return;
        open.push(i); seen.add(i); draw();
        if (open.length === 2) resolve('me');
    }
    function resolve(who) {
        busy = true;
        later(() => {
            const a = open[0], b = open[1];
            if (deck[a] === deck[b]) {
                matched[a] = matched[b] = who; score[who]++; open = []; busy = false;
                draw();
                if (finished()) { if (score.me > score.ai) localWin('mem'); return; }
                if (who === 'ai') later(aiMove, 500);
            } else {
                open = []; busy = false; turn = who === 'me' ? 'ai' : 'me'; draw();
                if (turn === 'ai') later(aiMove, 600);
            }
        }, 800);
    }
    function aiMove() {
        if (finished() || turn !== 'ai') return;
        busy = true;
        const unmatched = deck.map((e, i) => i).filter(i => !matched[i]);
        const known = {}; let pair = null;
        seen.forEach(i => { if (matched[i]) return; const k = deck[i]; if (known[k] !== undefined && known[k] !== i) pair = [known[k], i]; else known[k] = i; });
        let c1, c2 = -1;
        if (pair && Math.random() < remember()) { c1 = pair[0]; c2 = pair[1]; }
        else {
            const unseen = unmatched.filter(i => !seen.has(i));
            const pool1 = unseen.length ? unseen : unmatched;
            c1 = pool1[Math.floor(Math.random() * pool1.length)];
        }
        open = [c1]; seen.add(c1); draw();
        later(() => {
            if (c2 < 0) {
                const k = deck[c1]; const match = [...seen].find(i => i !== c1 && !matched[i] && deck[i] === k);
                if (match !== undefined && Math.random() < remember()) c2 = match;
                else {
                    const rest = unmatched.filter(i => i !== c1); const unseen2 = rest.filter(i => !seen.has(i));
                    const pool2 = unseen2.length ? unseen2 : rest;
                    c2 = pool2[Math.floor(Math.random() * pool2.length)];
                }
            }
            open = [c1, c2]; seen.add(c2); draw(); resolve('ai');
        }, 650);
    }
    start();
}
function localWs(body, laterRaw) {
    let gen = 0;
    const later = (fn, ms) => { const g = gen; laterRaw(() => { if (g === gen) fn(); }, ms); };
    const lv = levelSelect(() => start());
    let puz, owners, sel, aiTimer;
    const delay = () => ({ easy: 26000, normal: 16000, hard: 9000 }[lv.get()] || 16000) * (0.7 + Math.random() * 0.6);
    function start() { gen++; puz = genWordSearch(Math.floor(Math.random() * 2000000000) + 1); owners = new Array(puz.words.length).fill(''); sel = null; draw(); later(aiTick, delay()); }
    function done() { return owners.every(x => x); }
    function aiTick() {
        if (done()) return;
        const free = owners.map((o, i) => o ? -1 : i).filter(i => i >= 0);
        owners[free[Math.floor(Math.random() * free.length)]] = 'other';
        draw();
        if (!done()) later(aiTick, delay()); else { if (owners.filter(o => o === 'me').length > owners.filter(o => o === 'other').length) localWin('ws'); }
    }
    function draw() {
        body.innerHTML = '';
        body.appendChild(lv.row);
        const mine = owners.filter(o => o === 'me').length, ai = owners.filter(o => o === 'other').length;
        body.appendChild(mkEl('div', 'game-title', '🔎 ' + puz.cat.icon + ' ' + puz.cat.name));
        body.appendChild(mkEl('div', 'game-players', 'Tú ' + mine + '  ·  IA ' + ai + '  (de ' + puz.words.length + ') · ¡la IA también busca!'));
        wsRender(body, puz, owners, sel, (i) => {
            if (done()) return;
            if (sel === null) { sel = i; draw(); return; }
            if (sel === i) { sel = null; draw(); return; }
            const w = wsFindWord(puz, sel, i); sel = null;
            if (w >= 0 && !owners[w]) { owners[w] = 'me'; draw(); if (done() && owners.filter(o => o === 'me').length > owners.filter(o => o === 'other').length) localWin('ws'); }
            else { showToast(w >= 0 ? 'Esa palabra ya está encontrada.' : 'Esas letras no forman una palabra de la lista.', 1500); draw(); }
        });
        if (done()) {
            body.appendChild(mkEl('div', 'game-status', mine === ai ? '🤝 Empate' : (mine > ai ? '🎉 ¡Ganaste!' : '😅 Ganó la IA')));
            body.appendChild(playAgainBtn(start));
        } else body.appendChild(mkEl('div', 'game-status', sel === null ? '👆 Toca la primera y la última letra de una palabra' : '👆 Ahora toca la última letra'));
    }
    start();
}
function localDuo(kind) {
    return function (body) {
        let qs, i, mine, ai;
        function start() { qs = pickN(duoBank(kind).length, DUO_ROUNDS); i = 0; mine = ''; ai = ''; draw(); }
        function draw() {
            body.innerHTML = '';
            if (i >= qs.length) {
                duoRows(body, kind, qs, mine, ai, 'Tú', 'IA');
                const n = duoMatches(mine, ai);
                body.appendChild(mkEl('div', 'game-status', 'Coincidís en ' + n + ' de ' + qs.length + ' · ' + duoVerdict(n, qs.length)));
                body.appendChild(mkEl('div', 'local-note', 'La IA contesta al azar, ¡es solo para practicar! Con un amigo es mucho más divertido.'));
                body.appendChild(playAgainBtn(start));
                return;
            }
            const qd = duoQuestion(kind, qs[i]);
            body.appendChild(mkEl('div', 'quiz-progress', 'Pregunta ' + (i + 1) + ' de ' + qs.length));
            body.appendChild(mkEl('div', 'quiz-q', qd.text));
            const opts = mkEl('div', 'quiz-options');
            qd.options.forEach((t, k) => {
                const b = mkEl('button', 'quiz-opt', t); b.type = 'button';
                b.addEventListener('click', () => { mine += String(k); ai += String(Math.floor(Math.random() * qd.options.length)); i++; draw(); });
                opts.appendChild(b);
            });
            body.appendChild(opts);
        }
        start();
    };
}


// ═══════════════════════════════════════════════════════════════════════
// v3.4.27: Hundir la flota, Damas, Dominó, Conecta palabras, Pares o nones,
// Cara o cruz y dados, Quién es quién, Verdad/Reto/Mata-Salva-Besa-Casa,
// Tapa topos y Sudoku
// ═══════════════════════════════════════════════════════════════════════
GAME_LIST.push(
    { kind: 'fleet', icon: '🚢', name: 'Hundir la flota' },
    { kind: 'chk', icon: '⚫', name: 'Damas' },
    { kind: 'chess', icon: '♔', name: 'Ajedrez' },
    { kind: 'dom', icon: '🎴', name: 'Dominó' },
    { kind: 'escoba', icon: '🧹', name: 'La Escoba' },
    { kind: 'chain', icon: '🔗', name: 'Conecta palabras' },
    { kind: 'pn', icon: '✌️', name: 'Pares o nones' },
    { kind: 'coin', icon: '🪙', name: 'Cara o cruz y dados', solo: true },
    { kind: 'qq', icon: '🕵️', name: 'Quién es quién' },
    { kind: 'tod', icon: '🔥', name: 'Verdad, reto y más', solo: true },
    { kind: 'mole', icon: '🐹', name: 'Tapa topos', solo: true, soloOnly: true },
    { kind: 'sdk', icon: '🔢', name: 'Sudoku', solo: true, soloOnly: true }
);
const G427_KINDS = ['fleet', 'chk', 'chess', 'dom', 'escoba', 'chain', 'pn', 'coin', 'qq', 'tod'];
const SETUP427 = ['coin', 'pn'];
G427_KINDS.forEach(k => GAME_NEW_KINDS.push(k));
let sdkKey = null;
const ui427 = {};
function ranInt(n) { return Math.floor(Math.random() * n); }
function pickOne(arr) { return arr[ranInt(arr.length)]; }
function emptyStr(n) { return new Array(n + 1).join('-'); }

// ───── Hundir la flota ─────
const FL_N = 8, FL_SHIPS = [4, 3, 3, 2, 2];
function flNewFleet() {
    const g = new Array(FL_N * FL_N).fill('0');
    FL_SHIPS.forEach((len, k) => {
        for (let t = 0; t < 800; t++) {
            const h = Math.random() < 0.5;
            const x = ranInt(h ? FL_N - len + 1 : FL_N), y = ranInt(h ? FL_N : FL_N - len + 1);
            const cells = [];
            for (let i = 0; i < len; i++) cells.push((y + (h ? 0 : i)) * FL_N + x + (h ? i : 0));
            if (cells.every(c => g[c] === '0')) { cells.forEach(c => { g[c] = String(k + 1); }); break; }
        }
    });
    return g.join('');
}
function flShipSunk(fleet, shots, id) { for (let i = 0; i < fleet.length; i++) if (fleet[i] === id && shots[i] !== 'x') return false; return true; }
function flAllSunk(fleet, shots) { for (let i = 0; i < fleet.length; i++) if (fleet[i] !== '0' && shots[i] !== 'x') return false; return true; }
function flShoot(fleet, shots, i) {
    const hit = fleet[i] !== '0'; const s = shots.split(''); s[i] = hit ? 'x' : 'o'; const ns = s.join('');
    return { shots: ns, hit: hit, sunk: (hit && flShipSunk(fleet, ns, fleet[i])) ? fleet[i] : '', win: flAllSunk(fleet, ns) };
}
function flBoard(container, label, fleet, shots, showShips, onCell) {
    const wrap = mkEl('div', 'fl-wrap');
    wrap.appendChild(mkEl('div', 'fl-label', label));
    const grid = mkEl('div', 'fl-grid');
    for (let i = 0; i < FL_N * FL_N; i++) {
        const sh = shots[i], ship = fleet[i] !== '0';
        let cls = 'fl-cell', txt = '';
        if (sh === 'o') { cls += ' miss'; txt = '•'; }
        else if (sh === 'x') { cls += (flShipSunk(fleet, shots, fleet[i]) ? ' sunk' : ' hit'); txt = flShipSunk(fleet, shots, fleet[i]) ? '☠' : '💥'; }
        else if (showShips && ship) cls += ' ship';
        const b = mkEl('button', cls, txt); b.type = 'button'; b.dataset.i = String(i);
        b.disabled = !onCell || sh !== '-';
        if (onCell) b.addEventListener('click', (e) => { e.stopPropagation(); onCell(i); });
        grid.appendChild(b);
    }
    wrap.appendChild(grid); container.appendChild(wrap);
}
async function playFleet(msgId, idx) {
    const m = findGameMsg(msgId, 'fleet'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid;
    if (g.status !== 'playing' || g.turn !== me || (me !== g.a && me !== g.b)) return;
    const my = me === g.a ? 'a' : 'b', op = my === 'a' ? 'b' : 'a';
    const myShots = g['s' + my];
    if (!(idx >= 0 && idx < FL_N * FL_N) || myShots[idx] !== '-') return;
    const res = flShoot(g['f' + op], myShots, idx);
    const f = { ['game.s' + my]: res.shots, 'game.turn': op === 'a' ? g.a : g.b };
    if (res.win) { f['game.status'] = 'won'; f['game.winner'] = me; }
    showToast(res.sunk ? '💥 ¡Hundido!' : (res.hit ? '🔥 ¡Tocado!' : '💧 Agua'), 1500);
    await updateGameFields(msgId, f);
}

// ───── Damas ─────
const CK_ALL = [[-1, -1], [-1, 1], [1, -1], [1, 1]];
const CK_FWD = { r: [[-1, -1], [-1, 1]], b: [[1, -1], [1, 1]] };
function ckInit() {
    let s = '';
    for (let r = 0; r < 8; r++) for (let c = 0; c < 8; c++) s += ((r + c) % 2 === 1) ? (r < 3 ? 'b' : (r > 4 ? 'r' : '-')) : '-';
    return s;
}
function ckJumpsFrom(arr, idx, caps, king, side, out, start) {
    const r = Math.floor(idx / 8), c = idx % 8; let found = false;
    (king ? CK_ALL : CK_FWD[side]).forEach(d => {
        const r2 = r + 2 * d[0], c2 = c + 2 * d[1];
        if (r2 < 0 || r2 > 7 || c2 < 0 || c2 > 7) return;
        const i1 = (r + d[0]) * 8 + (c + d[1]), i2 = r2 * 8 + c2, mid = arr[i1];
        if (mid !== '-' && mid.toLowerCase() !== side && caps.indexOf(i1) === -1 && arr[i2] === '-') {
            found = true;
            const ncaps = caps.concat([i1]);
            const becomesKing = !king && ((side === 'r' && r2 === 0) || (side === 'b' && r2 === 7));
            if (becomesKing) out.push({ from: start, to: i2, caps: ncaps });
            else ckJumpsFrom(arr, i2, ncaps, king, side, out, start);
        }
    });
    if (!found && caps.length) out.push({ from: start, to: idx, caps: caps });
}
function ckMoves(board, side) {
    const jumps = [], steps = [];
    for (let i = 0; i < 64; i++) {
        const ch = board[i]; if (ch === '-' || ch.toLowerCase() !== side) continue;
        const king = ch !== ch.toLowerCase();
        const arr = board.split(''); arr[i] = '-';
        ckJumpsFrom(arr, i, [], king, side, jumps, i);
        const r = Math.floor(i / 8), c = i % 8;
        (king ? CK_ALL : CK_FWD[side]).forEach(d => {
            const r1 = r + d[0], c1 = c + d[1];
            if (r1 < 0 || r1 > 7 || c1 < 0 || c1 > 7) return;
            if (board[r1 * 8 + c1] === '-') steps.push({ from: i, to: r1 * 8 + c1, caps: [] });
        });
    }
    // Captura opcional (no obliga a comer)
    return jumps.concat(steps);
}
function ckApply(board, mv) {
    const arr = board.split(''); let p = arr[mv.from];
    arr[mv.from] = '-'; mv.caps.forEach(c => { arr[c] = '-'; });
    const r = Math.floor(mv.to / 8);
    if (p === 'r' && r === 0) p = 'R'; else if (p === 'b' && r === 7) p = 'B';
    arr[mv.to] = p; return arr.join('');
}
function ckEval(board, side) {
    let v = 0;
    for (let i = 0; i < 64; i++) {
        const ch = board[i]; if (ch === '-') continue;
        const s = ch.toLowerCase(), king = ch !== s, r = Math.floor(i / 8);
        let val = king ? 160 : 100 + (s === 'r' ? (7 - r) : r) * 3;
        v += (s === side ? 1 : -1) * val;
    }
    return v;
}
function ckNega(board, side, depth, alpha, beta) {
    const mvs = ckMoves(board, side);
    if (!mvs.length) return -100000 - depth;
    if (depth <= 0) return ckEval(board, side);
    let best = -Infinity; const opp = side === 'r' ? 'b' : 'r';
    for (const mv of mvs) {
        const v = -ckNega(ckApply(board, mv), opp, depth - 1, -beta, -alpha);
        if (v > best) best = v; if (best > alpha) alpha = best; if (alpha >= beta) break;
    }
    return best;
}
function ckAi(board, side, level) {
    const mvs = ckMoves(board, side); if (!mvs.length) return null;
    if (level === 'easy' && Math.random() < 0.6) return pickOne(mvs);
    const depth = level === 'hard' ? 5 : (level === 'easy' ? 1 : 3);
    const opp = side === 'r' ? 'b' : 'r'; let best = -Infinity, bestMvs = [];
    mvs.forEach(mv => {
        const v = -ckNega(ckApply(board, mv), opp, depth - 1, -Infinity, Infinity);
        if (v > best) { best = v; bestMvs = [mv]; } else if (v === best) bestMvs.push(mv);
    });
    return pickOne(bestMvs);
}
// Dibuja el tablero. flip: girado para el jugador de negras. sel/targets: selección actual
function ckBoardUi(container, board, flip, sel, targets, onCell) {
    const grid = mkEl('div', 'ck-board');
    for (let k = 0; k < 64; k++) {
        const i = flip ? 63 - k : k, r = Math.floor(i / 8), c = i % 8;
        const dark = (r + c) % 2 === 1, ch = board[i];
        const sq = mkEl('button', 'ck-sq ' + (dark ? 'dark' : 'light') + (sel === i ? ' sel' : '') + (targets.indexOf(i) !== -1 ? ' target' : ''));
        sq.type = 'button'; sq.dataset.i = String(i);
        if (ch !== '-') sq.appendChild(mkEl('span', 'ck-p ' + ch.toLowerCase() + (ch !== ch.toLowerCase() ? ' king' : ''), ch !== ch.toLowerCase() ? '♛' : ''));
        sq.addEventListener('click', (e) => { e.stopPropagation(); onCell(i); });
        grid.appendChild(sq);
    }
    container.appendChild(grid);
}
async function playChk(msgId, from, to) {
    const m = findGameMsg(msgId, 'chk'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid;
    if (g.status !== 'playing' || g.turn !== me || (me !== g.a && me !== g.b)) return;
    const side = me === g.a ? 'r' : 'b';
    const mv = ckMoves(g.board, side).find(x => x.from === from && x.to === to); if (!mv) return;
    const nb = ckApply(g.board, mv), opp = side === 'r' ? 'b' : 'r', other = me === g.a ? g.b : g.a;
    const f = { 'game.board': nb, 'game.turn': other };
    if (!ckMoves(nb, opp).length) { f['game.status'] = 'won'; f['game.winner'] = me; }
    await updateGameFields(msgId, f);
}

// ───── Dominó ─────
const DOM_TILES = [];
for (let i = 0; i <= 6; i++) for (let j = i; j <= 6; j++) DOM_TILES.push([i, j]);
function domEnds(board) {
    if (!board || !board.length) return null;
    return [Number(board[0].split('-')[0]), Number(board[board.length - 1].split('-')[1])];
}
function domSides(tileId, ends) {
    const t = DOM_TILES[tileId];
    if (!ends) return ['R'];
    const out = [];
    if (t[0] === ends[0] || t[1] === ends[0]) out.push('L');
    if (t[0] === ends[1] || t[1] === ends[1]) out.push('R');
    return out;
}
function domPlace(board, tileId, side) {
    const t = DOM_TILES[tileId], ends = domEnds(board);
    if (!ends) return [t[0] + '-' + t[1]];
    const nb = board.slice();
    if (side === 'L') nb.unshift(t[1] === ends[0] ? (t[0] + '-' + t[1]) : (t[1] + '-' + t[0]));
    else nb.push(t[0] === ends[1] ? (t[0] + '-' + t[1]) : (t[1] + '-' + t[0]));
    return nb;
}
function domPips(hand) { return hand.reduce((n, id) => n + DOM_TILES[id][0] + DOM_TILES[id][1], 0); }
function domDeal(aId, bId) {
    const all = shuffled(Array.from({ length: 28 }, (_, i) => i));
    const ha = all.slice(0, 7), hb = all.slice(7, 14), pile = all.slice(14);
    const best = (h) => { let b = -1; h.forEach(id => { const t = DOM_TILES[id]; const v = (t[0] === t[1] ? 100 : 0) + t[0] + t[1]; if (v > b) b = v; }); return b; };
    return { ha: ha, hb: hb, pile: pile, starter: best(ha) >= best(hb) ? aId : bId };
}
function domAi(hand, board, level) {
    const ends = domEnds(board); const opts = [];
    hand.forEach(id => domSides(id, ends).forEach(s => opts.push({ id: id, side: s })));
    if (!opts.length) return null;
    if (level === 'easy') return pickOne(opts);
    opts.sort((x, y) => (DOM_TILES[y.id][0] + DOM_TILES[y.id][1]) - (DOM_TILES[x.id][0] + DOM_TILES[x.id][1]));
    return opts[0];
}
function domTileUi(txt, cls) {
    const t = mkEl('span', 'dom-tile ' + (cls || ''));
    const p = String(txt).split('-');
    t.appendChild(mkEl('span', 'dom-half', p[0])); t.appendChild(mkEl('span', 'dom-sep')); t.appendChild(mkEl('span', 'dom-half', p[1]));
    return t;
}
function domBoardUi(container, board) {
    const row = mkEl('div', 'dom-board');
    if (!board.length) row.appendChild(mkEl('div', 'dom-empty', 'Mesa vacía'));
    board.forEach(e => row.appendChild(domTileUi(e)));
    container.appendChild(row);
}
// mano: lista de ids; onTile(id, side) cuando se decide dónde colocar
function domHandUi(container, hand, board, canPlay, selId, onSelect, onPlace) {
    const ends = domEnds(board);
    const row = mkEl('div', 'dom-hand');
    hand.forEach(id => {
        const t = DOM_TILES[id], sides = domSides(id, ends);
        const b = mkEl('button', 'dom-btn' + (selId === id ? ' sel' : '') + (canPlay && sides.length ? '' : ' no')); b.type = 'button'; b.dataset.id = String(id);
        b.disabled = !canPlay || !sides.length;
        b.appendChild(domTileUi(t[0] + '-' + t[1]));
        b.addEventListener('click', (e) => {
            e.stopPropagation();
            if (sides.length === 1 || !ends) onPlace(id, sides[0]); else onSelect(id);
        });
        row.appendChild(b);
    });
    container.appendChild(row);
    if (selId !== null && selId !== undefined && canPlay) {
        const ch = mkEl('div', 'dom-sides');
        ['L', 'R'].forEach(s => {
            if (domSides(selId, ends).indexOf(s) === -1) return;
            const b = mkEl('button', 'game-rematch dom-side', s === 'L' ? '◀ Izquierda (' + ends[0] + ')' : 'Derecha (' + ends[1] + ') ▶'); b.type = 'button';
            b.addEventListener('click', (e) => { e.stopPropagation(); onPlace(selId, s); });
            ch.appendChild(b);
        });
        container.appendChild(ch);
    }
}
async function playDom(msgId, tileId, side) {
    const m = findGameMsg(msgId, 'dom'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid;
    if (g.status !== 'playing' || g.turn !== me || (me !== g.a && me !== g.b)) return;
    const my = me === g.a ? 'a' : 'b', other = me === g.a ? g.b : g.a;
    const hand = (g['h' + my] || []).slice(); const pos = hand.indexOf(tileId);
    const ends = domEnds(g.board || []);
    if (pos === -1 || domSides(tileId, ends).indexOf(side) === -1) return;
    hand.splice(pos, 1);
    const f = { ['game.h' + my]: hand, 'game.board': domPlace(g.board || [], tileId, side), 'game.turn': other, 'game.passes': 0 };
    if (!hand.length) { f['game.status'] = 'won'; f['game.winner'] = me; }
    await updateGameFields(msgId, f);
}
async function drawDom(msgId) {
    const m = findGameMsg(msgId, 'dom'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid;
    if (g.status !== 'playing' || g.turn !== me) return;
    const my = me === g.a ? 'a' : 'b', hand = (g['h' + my] || []).slice(), pile = (g.pile || []).slice();
    const ends = domEnds(g.board || []);
    if (!pile.length || hand.some(id => domSides(id, ends).length)) return;
    hand.push(pile.shift());
    await updateGameFields(msgId, { ['game.h' + my]: hand, 'game.pile': pile });
}
async function passDom(msgId) {
    const m = findGameMsg(msgId, 'dom'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid;
    if (g.status !== 'playing' || g.turn !== me) return;
    const my = me === g.a ? 'a' : 'b', hand = g['h' + my] || [], ends = domEnds(g.board || []);
    if ((g.pile || []).length || hand.some(id => domSides(id, ends).length)) return;
    const passes = (g.passes || 0) + 1, other = me === g.a ? g.b : g.a;
    const f = { 'game.turn': other, 'game.passes': passes };
    if (passes >= 2) {
        const pa = domPips(g.ha || []), pb = domPips(g.hb || []);
        f['game.status'] = pa === pb ? 'draw' : 'won'; f['game.winner'] = pa === pb ? '' : (pa < pb ? g.a : g.b);
    }
    await updateGameFields(msgId, f);
}

// ───── Conecta palabras ─────
const CHAIN_MIN = 3;
let chainBankCache = null;
function chainBank() {
    if (chainBankCache) return chainBankCache;
    const set = new Set();
    HANG_CATS.forEach(c => c.words.forEach(w => set.add(w)));
    DRAW_WORDS.forEach(w => set.add(normLetters(w)));
    ['ARBOL', 'ALA', 'AGUA', 'AMIGO', 'ANILLO', 'BALON', 'BOTELLA', 'CASA', 'CAMINO', 'DADO', 'DEDO', 'DIENTE', 'ESCUELA', 'ESPEJO', 'FLOR', 'FRUTA', 'GLOBO', 'GUSANO', 'HOJA', 'HUEVO', 'HORMIGA', 'ISLA', 'IMAN', 'JUEGO', 'JABON', 'KILO', 'LIBRO', 'LAPIZ', 'LECHE', 'MANO', 'MESA', 'MUSEO', 'NIEVE', 'NUBE', 'NARIZ', 'OJO', 'OSO', 'OREJA', 'PAN', 'PATO', 'PLAYA', 'QUESO', 'RATON', 'RIO', 'ROPA', 'SAL', 'SOPA', 'SILLA', 'TREN', 'TAZA', 'TIERRA', 'UVA', 'UNICORNIO', 'VASO', 'VENTANA', 'VIENTO', 'XILOFONO', 'YATE', 'YOGUR', 'ZAPATO', 'ZANAHORIA', 'ZORRO', 'OVEJA', 'ABEJA', 'AVION', 'ANGEL', 'ESCALERA', 'NOCHE', 'ELFO', 'OLA', 'ARAÑA'].forEach(w => set.add(normLetters(w)));
    chainBankCache = Array.from(set).filter(w => w.length >= CHAIN_MIN);
    return chainBankCache;
}
function chainCheck(words, raw) {
    const w = normLetters(raw);
    if (w.length < CHAIN_MIN) return { ok: false, msg: 'La palabra tiene que tener al menos ' + CHAIN_MIN + ' letras.' };
    if (w.length > 20) return { ok: false, msg: 'Palabra demasiado larga.' };
    if (words.length && w[0] !== words[words.length - 1].slice(-1)) return { ok: false, msg: 'Tiene que empezar por la letra ' + words[words.length - 1].slice(-1) + '.' };
    if (words.indexOf(w) !== -1) return { ok: false, msg: 'Esa palabra ya se ha dicho.' };
    if (hasProfanity(String(raw))) return { ok: false, msg: 'Esa palabra no está permitida.' };
    return { ok: true, word: w };
}
function chainAiWord(words, level) {
    const need = words.length ? words[words.length - 1].slice(-1) : '';
    const opts = chainBank().filter(w => (!need || w[0] === need) && words.indexOf(w) === -1);
    if (!opts.length) return null;
    if (Math.random() < ({ easy: 0.25, normal: 0.08, hard: 0 }[level] || 0)) return null;
    return pickOne(opts);
}
async function playChain(msgId, raw) {
    const m = findGameMsg(msgId, 'chain'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid;
    if (g.status !== 'playing' || g.turn !== me || (me !== g.a && me !== g.b)) return;
    const words = Array.isArray(g.words) ? g.words : [];
    const chk = chainCheck(words, raw);
    if (!chk.ok) { showToast(chk.msg, 2500); return; }
    await updateGameFields(msgId, { 'game.words': words.concat([chk.word]), 'game.turn': me === g.a ? g.b : g.a });
}
async function giveUpChain(msgId) {
    const m = findGameMsg(msgId, 'chain'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid;
    if (g.status !== 'playing' || g.turn !== me) return;
    await updateGameFields(msgId, { 'game.status': 'over', 'game.loser': me });
}

// ───── Pares o nones ─────
function pnResult(fa, fb, pickA) {
    const sum = Number(fa) + Number(fb), even = sum % 2 === 0;
    return { sum: sum, par: even, aWins: (pickA === 'par') === even };
}
async function playPn(msgId, n) {
    const m = findGameMsg(msgId, 'pn'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid;
    if (g.status !== 'playing' || (me !== g.a && me !== g.b) || !(n >= 0 && n <= 5)) return;
    const fing = g.fingers || {}; if (fing[me] !== undefined) return;
    const other = me === g.a ? g.b : g.a;
    const f = { ['game.fingers.' + me]: n };
    if (fing[other] !== undefined) {
        const fa = me === g.a ? n : fing[g.a], fb = me === g.b ? n : fing[g.b];
        const r = pnResult(fa, fb, g.pickA);
        f['game.status'] = 'done'; f['game.winner'] = r.aWins ? g.a : g.b;
    }
    await updateGameFields(msgId, f);
}

// ───── Cara o cruz y dados ─────
function coinRoll(mode) {
    if (mode === 'd1') return [1 + ranInt(6)];
    if (mode === 'd2') return [1 + ranInt(6), 1 + ranInt(6)];
    return [ranInt(2)];
}
const DICE_FACES = ['', '⚀', '⚁', '⚂', '⚃', '⚄', '⚅'];
function coinFace(mode, res) {
    if (mode === 'coin') return { big: res[0] === 0 ? '🙂' : '⚜️', text: res[0] === 0 ? 'CARA' : 'CRUZ' };
    return { big: res.map(n => DICE_FACES[n]).join(' '), text: res.join(' + ') + (res.length > 1 ? ' = ' + (res[0] + res[1]) : '') };
}
const coinSeen = new Set();
function coinUi(container, mode, res, animate) {
    const f = coinFace(mode, res);
    const big = mkEl('div', 'coin-big' + (animate ? ' spin' : ''), f.big);
    container.appendChild(big);
    container.appendChild(mkEl('div', 'coin-text', f.text));
}
function renderCoinSetup(body, title) {
    title.textContent = '🪙 Cara o cruz y dados';
    const box = mkEl('div', 'game-choices');
    [['coin', '🪙', 'Cara o cruz'], ['d1', '🎲', 'Un dado'], ['d2', '🎲', 'Dos dados']].forEach(([k, ic, t]) => {
        const b = mkEl('button', 'game-choice coin-choice'); b.type = 'button'; b.dataset.mode = k;
        b.appendChild(mkEl('span', 'gc-icon', ic)); b.appendChild(document.createTextNode(' ' + t));
        b.addEventListener('click', () => createGame('coin', { mode: k }));
        box.appendChild(b);
    });
    const back = mkEl('button', 'game-back'); back.type = 'button'; back.textContent = '← Atrás';
    back.addEventListener('click', () => { gameMenu.step = 'mode'; renderGameMenu(); });
    box.appendChild(back); body.appendChild(box);
}
function renderPnSetup(body, title) {
    title.textContent = '✌️ Pares o nones';
    const box = mkEl('div', 'game-choices');
    box.appendChild(mkEl('div', 'game-mode-note', '¿Qué eliges? Tu amigo tendrá lo contrario.'));
    [['par', '✌️', 'Pares'], ['non', '☝️', 'Nones']].forEach(([k, ic, t]) => {
        const b = mkEl('button', 'game-choice pn-choice'); b.type = 'button'; b.dataset.pick = k;
        b.appendChild(mkEl('span', 'gc-icon', ic)); b.appendChild(document.createTextNode(' ' + t));
        b.addEventListener('click', () => createGame('pn', { pick: k }));
        box.appendChild(b);
    });
    const back = mkEl('button', 'game-back'); back.type = 'button'; back.textContent = '← Atrás';
    back.addEventListener('click', () => { gameMenu.step = 'mode'; renderGameMenu(); });
    box.appendChild(back); body.appendChild(box);
}

// ───── Quién es quién ─────
const QQ_CHARS = [
    { n: 'Ana', e: '👩‍🦰', t: ['chica', 'pelirrojo'] }, { n: 'Beto', e: '👨‍🦰', t: ['chico', 'pelirrojo'] },
    { n: 'Carla', e: '👱‍♀️', t: ['chica', 'rubio'] }, { n: 'Dani', e: '👱‍♂️', t: ['chico', 'rubio'] },
    { n: 'Eva', e: '👩‍🦱', t: ['chica', 'rizado'] }, { n: 'Fran', e: '👨‍🦱', t: ['chico', 'rizado'] },
    { n: 'Gema', e: '👵', t: ['chica', 'blanco', 'mayor'] }, { n: 'Hugo', e: '👴', t: ['chico', 'blanco', 'mayor'] },
    { n: 'Iris', e: '👩‍🦲', t: ['chica', 'calvo'] }, { n: 'Juan', e: '👨‍🦲', t: ['chico', 'calvo'] },
    { n: 'Kiko', e: '🧔', t: ['chico', 'barba'] }, { n: 'Pepe', e: '🤓', t: ['chico', 'gafas'] },
    { n: 'Rosa', e: '😎', t: ['chica', 'gafas'] }, { n: 'Tomás', e: '🤠', t: ['chico', 'sombrero'] },
    { n: 'Vera', e: '👷‍♀️', t: ['chica', 'sombrero'] }, { n: 'Marcos', e: '👨', t: ['chico'] }
];
const QQ_Q = [
    ['chico', '¿Es un chico?'], ['chica', '¿Es una chica?'], ['rubio', '¿Tiene el pelo rubio?'], ['pelirrojo', '¿Tiene el pelo rojo?'],
    ['rizado', '¿Tiene el pelo rizado?'], ['blanco', '¿Tiene el pelo blanco?'], ['calvo', '¿Es calvo o calva?'], ['barba', '¿Tiene barba?'],
    ['gafas', '¿Lleva gafas?'], ['sombrero', '¿Lleva sombrero o casco?'], ['mayor', '¿Es mayor?']
];
function qqAnswer(secretIdx, qi) { return QQ_CHARS[secretIdx].t.indexOf(QQ_Q[qi][0]) !== -1 ? 1 : 0; }
function qqCandidates(log) { return QQ_CHARS.map((c, i) => i).filter(i => log.every(e => qqAnswer(i, e.q) === e.r)); }
function qqAiQuestion(cands, asked) {
    let best = -1, bestScore = 1e9;
    QQ_Q.forEach((q, qi) => {
        if (asked.indexOf(qi) !== -1) return;
        const yes = cands.filter(i => qqAnswer(i, qi) === 1).length;
        if (yes === 0 || yes === cands.length) return;
        const sc = Math.abs(cands.length / 2 - yes);
        if (sc < bestScore) { bestScore = sc; best = qi; }
    });
    return best;
}
function qqCrossKey(id) { return 'chatsek-qqx-' + id; }
function qqLoadCross(id) { try { return new Set(JSON.parse(localStorage.getItem(qqCrossKey(id)) || '[]')); } catch (e) { return new Set(); } }
function qqSaveCross(id, set) { try { localStorage.setItem(qqCrossKey(id), JSON.stringify(Array.from(set))); } catch (e) { } }
// c: { phase, mySecret, log:[{who,q,r}], crossed:Set, ui:{mode,pending}, canAct, canPick, interactive, onPick, onAsk, onGuess, onCross, rerender }
function qqView(container, c) {
    const ui = c.ui;
    if (c.phase !== 'pick' && c.mySecret >= 0) container.appendChild(mkEl('div', 'qq-mine', 'Tu personaje: ' + QQ_CHARS[c.mySecret].e + ' ' + QQ_CHARS[c.mySecret].n));
    if (c.phase === 'pick') container.appendChild(mkEl('div', 'game-mode-note', c.mySecret >= 0 ? '✅ Ya has elegido. Esperando al otro jugador…' : (c.canPick ? 'Toca tu personaje secreto y confírmalo.' : 'Pulsa «Pantalla completa» para elegir tu personaje.')));
    const grid = mkEl('div', 'qq-grid');
    QQ_CHARS.forEach((ch, i) => {
        const crossed = c.crossed.has(i) && c.phase !== 'pick';
        const b = mkEl('button', 'qq-char' + (crossed ? ' crossed' : '') + (ui.pending === i ? ' sel' : '') + (c.mySecret === i ? ' mine' : ''));
        b.type = 'button'; b.dataset.i = String(i);
        b.appendChild(mkEl('span', 'qq-e', ch.e)); b.appendChild(mkEl('span', 'qq-n', ch.n));
        b.disabled = !c.interactive;
        b.addEventListener('click', (e) => {
            e.stopPropagation();
            if (c.phase === 'pick') { if (c.canPick) { ui.pending = i; c.rerender(); } return; }
            if (ui.mode === 'guess') { ui.pending = i; c.rerender(); return; }
            if (c.crossed.has(i)) c.crossed.delete(i); else c.crossed.add(i);
            c.onCross(); c.rerender();
        });
        grid.appendChild(b);
    });
    container.appendChild(grid);
    if (c.phase === 'pick' && c.canPick && ui.pending >= 0) {
        const ok = mkEl('button', 'btn-login qq-confirm', '✅ Este es mi personaje: ' + QQ_CHARS[ui.pending].n); ok.type = 'button';
        ok.addEventListener('click', (e) => { e.stopPropagation(); const i = ui.pending; ui.pending = -1; c.onPick(i); });
        container.appendChild(ok);
    }
    if (c.phase === 'play' && c.interactive && c.canAct) {
        if (ui.mode === 'guess') {
            container.appendChild(mkEl('div', 'game-mode-note', '🎯 Toca el personaje que crees que es. ¡Si fallas, pierdes!'));
            if (ui.pending >= 0) {
                const ok = mkEl('button', 'btn-login qq-confirm', '🎯 ¡Es ' + QQ_CHARS[ui.pending].n + '!'); ok.type = 'button';
                ok.addEventListener('click', (e) => { e.stopPropagation(); const i = ui.pending; ui.mode = 'ask'; ui.pending = -1; c.onGuess(i); });
                container.appendChild(ok);
            }
            const cancel = mkEl('button', 'game-back', '← Mejor pregunto'); cancel.type = 'button';
            cancel.addEventListener('click', (e) => { e.stopPropagation(); ui.mode = 'ask'; ui.pending = -1; c.rerender(); });
            container.appendChild(cancel);
        } else {
            const asked = c.log.filter(e => e.who === 'me').map(e => e.q);
            const qs = mkEl('div', 'qq-qs');
            QQ_Q.forEach((q, qi) => {
                const b = mkEl('button', 'qq-q', q[1]); b.type = 'button'; b.dataset.q = String(qi); b.disabled = asked.indexOf(qi) !== -1;
                b.addEventListener('click', (e) => { e.stopPropagation(); c.onAsk(qi); });
                qs.appendChild(b);
            });
            container.appendChild(qs);
            const g = mkEl('button', 'game-rematch qq-guess', '🎯 Quiero adivinar'); g.type = 'button';
            g.addEventListener('click', (e) => { e.stopPropagation(); ui.mode = 'guess'; ui.pending = -1; c.rerender(); });
            container.appendChild(g);
        }
    }
    if (c.log.length) {
        const list = mkEl('div', 'qq-log');
        c.log.slice(-6).forEach(e => list.appendChild(mkEl('div', 'qq-log-row ' + e.who, (e.who === 'me' ? 'Tú' : 'Rival') + ': ' + QQ_Q[e.q][1] + '  →  ' + (e.r ? '✅ Sí' : '❌ No'))));
        container.appendChild(list);
    }
}
async function playQqPick(msgId, idx) {
    const m = findGameMsg(msgId, 'qq'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid, sec = g.sec || {};
    if (g.status !== 'pick' || (me !== g.a && me !== g.b) || sec[me] !== undefined || !(idx >= 0 && idx < QQ_CHARS.length)) return;
    const other = me === g.a ? g.b : g.a;
    const f = { ['game.sec.' + me]: idx };
    if (sec[other] !== undefined) f['game.status'] = 'playing';
    await updateGameFields(msgId, f);
}
async function playQqAsk(msgId, qi) {
    const m = findGameMsg(msgId, 'qq'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid, other = me === g.a ? g.b : g.a, sec = g.sec || {};
    if (g.status !== 'playing' || g.turn !== me || sec[other] === undefined || !(qi >= 0 && qi < QQ_Q.length)) return;
    const log = Array.isArray(g.log) ? g.log : [];
    if (log.some(e => e.u === me && e.q === qi)) return;
    await updateGameFields(msgId, { 'game.log': log.concat([{ u: me, q: qi, r: qqAnswer(sec[other], qi) }]), 'game.turn': other });
}
async function playQqGuess(msgId, ci) {
    const m = findGameMsg(msgId, 'qq'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid, other = me === g.a ? g.b : g.a, sec = g.sec || {};
    if (g.status !== 'playing' || g.turn !== me || sec[other] === undefined) return;
    await updateGameFields(msgId, { 'game.status': 'won', 'game.winner': sec[other] === ci ? me : other });
}

// ───── Verdad, reto y Mata-Salva-Besa-Casa ─────
const TOD_TRUTHS = [
    '¿Quién te gusta de tu clase? (si no, di «nadie»)', '¿Cuál ha sido tu momento más vergonzoso?', '¿Cuál es tu mayor mentira?',
    '¿Has copiado alguna vez en un examen?', '¿Qué es lo que más miedo te da?', '¿Qué es lo más raro que has comido?',
    '¿Has llorado alguna vez por una película? ¿Cuál?', '¿Qué secreto pequeño no le has contado a nadie?', '¿Qué es lo peor que has hecho y nadie se enteró?',
    '¿Qué apodo te da más rabia?', '¿Has fingido estar enfermo para no ir al cole?', '¿Qué es lo más gracioso que has hecho para que alguien se riese?',
    '¿Qué cosa de ti te da más vergüenza?', '¿A qué famoso te gustaría conocer y qué le dirías?', '¿Cuál es el peor regalo que te han hecho?',
    '¿Has roto algo y has echado la culpa a otro?', '¿Cuál es tu mayor manía?', '¿Qué es lo más atrevido que has hecho?',
    '¿Te has quedado alguna vez encerrado en algún sitio?', '¿Qué es lo que más te cuesta decir «lo siento»?', '¿Con qué personaje de dibujos te identificas y por qué?',
    '¿Cuál es el chiste más malo que sabes?', '¿Qué es lo primero que harías si fueses invisible un día?', '¿Has hablado alguna vez solo en voz alta? ¿Qué decías?',
    '¿Qué es lo que más envidia te da de un amigo?', '¿Qué mensaje has enviado por error a la persona equivocada?', '¿Cuál es tu cantante o grupo favorito del que te da vergüenza hablar?',
    '¿Cuál es la última mentira que dijiste?', '¿Qué es lo más embarazoso que te ha pasado delante de toda la clase?', '¿Te has hecho pis alguna vez en un sitio raro?'
];
const TOD_DARES = [
    'Escribe tu próximo mensaje solo con emojis.', 'Cuenta el peor chiste que sepas.', 'Manda una nota de voz imitando a un animal.',
    'Manda una nota de voz cantando el estribillo de una canción.', 'Escribe cinco cosas buenas de tu amigo.', 'Di un trabalenguas tres veces seguidas (en nota de voz).',
    'Habla con voz de robot durante los próximos tres mensajes.', 'Haz una nota de voz diciendo «hola» de la forma más graciosa que puedas.',
    'Escribe un mensaje con los ojos cerrados y envíalo tal cual sale.', 'Inventa una palabra nueva y explica qué significa.', 'Escribe un poema de dos líneas sobre tu amigo.',
    'Imita a un profesor o a un youtuber en una nota de voz.', 'Manda tu mejor cara de susto con emojis (sin repetir).', 'Cuenta un cuento de tres frases.',
    'Escribe tu nombre con la mano que no usas y cuéntanos qué tal ha salido.', 'Di el abecedario al revés (en nota de voz).', 'Describe tu día con solo cinco palabras.',
    'Haz una nota de voz contando tu sueño más raro.', 'Escribe tres mensajes seguidos sin usar la letra «a».', 'Pon un apodo gracioso a tu amigo durante el resto del día.',
    'Cuenta hasta 20 en otro idioma (en nota de voz).', 'Escribe una frase sin vocales y que tu amigo la adivine.', 'Dile a tu amigo un piropo muy exagerado.',
    'Haz tu mejor imitación de un personaje de dibujos en nota de voz.', 'Escribe una adivinanza y que tu amigo la resuelva.', 'Describe tu comida favorita sin decir su nombre.',
    'Manda un mensaje diciendo algo muy dramático sobre una tontería.', 'Haz una nota de voz riéndote de la forma más rara posible.', 'Cuenta qué harías con un millón de euros en 10 segundos de audio.',
    'Di tres cosas que no se te dan nada bien.'
];
const MSKB_NAMES = ['Spider-Man', 'Elsa', 'Shrek', 'Messi', 'Cristiano Ronaldo', 'Batman', 'Pikachu', 'Mario', 'Bob Esponja', 'Harry Potter', 'Darth Vader', 'Peppa Pig', 'Ladybug', 'Goku', 'Iron Man', 'Sonic', 'Gru', 'Buzz Lightyear', 'Woody', 'Un minion', 'Mickey Mouse', 'Homer Simpson', 'Dora la exploradora', 'Mario Bros Luigi', 'Elmo', 'Wonder Woman', 'Hulk', 'Superman', 'Rapunzel', 'Simba', 'Olaf', 'Baby Yoda', 'Chuck Norris', 'La Patrulla Canina (Chase)', 'Stitch', 'Minecraft Steve', 'Creeper', 'Mr. Bean', 'Capitán América', 'Bugs Bunny'];
const MSKB_ACTIONS = ['☠️ Matar', '🛟 Salvar', '💋 Besar', '💍 Casar'];
function todNewCard(t) {
    if (t === 'v') return { t: 'v', i: ranInt(TOD_TRUTHS.length) };
    if (t === 'r') return { t: 'r', i: ranInt(TOD_DARES.length) };
    return { t: 'm', items: pickN(MSKB_NAMES.length, 4), pick: '' };
}
// card; canDo: el jugador puede actuar; assign: array de 4 (acción por personaje o -1)
function todCardUi(container, card, canDo, assign, onAssign, rerender) {
    const head = card.t === 'v' ? '🔍 VERDAD' : (card.t === 'r' ? '💪 RETO' : '💘 MATA, SALVA, BESA O CASA');
    container.appendChild(mkEl('div', 'tod-head', head));
    if (card.t !== 'm') { container.appendChild(mkEl('div', 'tod-text', card.t === 'v' ? TOD_TRUTHS[card.i] : TOD_DARES[card.i])); return; }
    const done = !!card.pick;
    const pickArr = done ? card.pick.split('').map(Number) : assign;
    container.appendChild(mkEl('div', 'game-mode-note', done ? 'Esta es su elección:' : (canDo ? 'Asigna una acción a cada personaje (sin repetir).' : 'Está eligiendo…')));
    card.items.forEach((nameIdx, k) => {
        const row = mkEl('div', 'mskb-row');
        row.appendChild(mkEl('div', 'mskb-name', MSKB_NAMES[nameIdx]));
        const acts = mkEl('div', 'mskb-acts');
        MSKB_ACTIONS.forEach((a, ai) => {
            const used = pickArr.indexOf(ai) !== -1 && pickArr[k] !== ai;
            const b = mkEl('button', 'mskb-act' + (pickArr[k] === ai ? ' sel' : ''), a); b.type = 'button'; b.dataset.k = String(k); b.dataset.a = String(ai);
            b.disabled = done || !canDo || used;
            b.addEventListener('click', (e) => { e.stopPropagation(); onAssign(k, ai); });
            acts.appendChild(b);
        });
        row.appendChild(acts); container.appendChild(row);
    });
}
async function playTodChoose(msgId, t) {
    const m = findGameMsg(msgId, 'tod'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid;
    if (g.turn !== me || g.card || ['v', 'r', 'm'].indexOf(t) === -1) return;
    await updateGameFields(msgId, { 'game.card': todNewCard(t) });
}
async function playTodPick(msgId, pickStr) {
    const m = findGameMsg(msgId, 'tod'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid;
    if (g.turn !== me || !g.card || g.card.t !== 'm' || g.card.pick || !/^[0-3]{4}$/.test(pickStr) || new Set(pickStr.split('')).size !== 4) return;
    await updateGameFields(msgId, { 'game.card.pick': pickStr });
}
async function playTodNext(msgId) {
    const m = findGameMsg(msgId, 'tod'); if (!m) return;
    const g = m.game, me = auth.currentUser.uid;
    if (g.turn !== me || !g.card) return;
    await updateGameFields(msgId, { 'game.card': null, 'game.turn': me === g.a ? g.b : g.a, 'game.done': (g.done || 0) + 1 });
}

// ───── Crear juegos, revancha y cajas del chat ─────
function makeGame427(kind, opts, me, other) {
    opts = opts || {};
    if (kind === 'fleet') return { text: '🎮 Hundir la flota', game: { kind: 'fleet', a: me, b: other, fa: flNewFleet(), fb: flNewFleet(), sa: emptyStr(64), sb: emptyStr(64), turn: me, status: 'playing', winner: '' } };
    if (kind === 'chk') return { text: '🎮 Damas', game: { kind: 'chk', a: me, b: other, board: ckInit(), turn: me, status: 'playing', winner: '' } };
    if (kind === 'chess') return { text: '♔ Ajedrez', game: { kind: 'chess', w: me, b: other, board: chInitBoard(), turn: me, castle: 'KQkq', ep: -1, lastMove: '', status: 'playing', winner: '', reason: '' } };
    if (kind === 'escoba') { const d = esDeck(); return { text: '🧹 La Escoba (baraja española)', game: { kind: 'escoba', a: me, b: other, deck: esStr(d.slice(10)), table: esStr(d.slice(6, 10)), hands: { [me]: esStr(d.slice(0, 3)), [other]: esStr(d.slice(3, 6)) }, caps: { [me]: '', [other]: '' }, esc: { [me]: 0, [other]: 0 }, lastCap: '', turn: other, status: 'playing', winner: '', reason: '' } }; }
    if (kind === 'dom') { const d = domDeal(me, other); return { text: '🎮 Dominó', game: { kind: 'dom', a: me, b: other, ha: d.ha, hb: d.hb, pile: d.pile, board: [], turn: d.starter, passes: 0, status: 'playing', winner: '' } }; }
    if (kind === 'chain') return { text: '🎮 Conecta palabras', game: { kind: 'chain', a: me, b: other, words: [], turn: me, status: 'playing', loser: '' } };
    if (kind === 'pn') return { text: '🎮 Pares o nones', game: { kind: 'pn', a: me, b: other, pickA: opts.pick === 'non' ? 'non' : 'par', fingers: {}, status: 'playing', winner: '' } };
    if (kind === 'coin') { const mode = ['coin', 'd1', 'd2'].indexOf(opts.mode) !== -1 ? opts.mode : 'coin'; return { text: mode === 'coin' ? '🪙 Cara o cruz' : '🎲 Dados', game: { kind: 'coin', mode: mode, res: coinRoll(mode), by: me } }; }
    if (kind === 'qq') return { text: '🎮 Quién es quién', game: { kind: 'qq', a: me, b: other, sec: {}, log: [], turn: me, status: 'pick', winner: '' } };
    if (kind === 'tod') return { text: '🎮 Verdad, reto y más', game: { kind: 'tod', a: me, b: other, turn: me, card: null, done: 0 } };
    return null;
}
function gameRematch427(msg) {
    const g = msg.game, me = auth.currentUser.uid;
    let ng = null;
    if (g.kind === 'coin') ng = makeGame427('coin', { mode: g.mode }, me, me === g.by ? '' : g.by);
    else if (g.kind === 'pn') ng = makeGame427('pn', { pick: g.pickA === 'par' ? 'non' : 'par' }, g.b, g.a);
    else if (g.kind === 'chess') ng = makeGame427('chess', {}, g.b, g.w);
    else ng = makeGame427(g.kind, {}, g.b, g.a);
    if (ng) return sendMessage(ng.text, 'game', false, { game: ng.game });
}
function gameWinnerLine(g, me, winner) {
    if (!winner) return '🤝 Empate';
    return winner === me ? '🎉 ¡Ganaste!' : '😅 Ganó ' + nameOfUid(winner);
}
function buildGameBox427(box, msg) {
    const g = msg.game, me = auth.currentUser.uid, full = box.dataset.full === '1';
    const key = g.kind + ':' + msg.id;
    const rerender = () => buildGameBox(box, msg);
    const isP = me === g.a || me === g.b;
    const other = me === g.a ? g.b : g.a;
    if (g.kind === 'fleet') {
        const my = me === g.a ? 'a' : 'b', op = my === 'a' ? 'b' : 'a';
        const myTurn = g.status === 'playing' && g.turn === me && isP;
        box.appendChild(mkEl('div', 'game-title', '🚢 Hundir la flota'));
        const left = FL_SHIPS.filter((l, k) => !flShipSunk(g['f' + op], g['s' + my], String(k + 1))).length;
        box.appendChild(mkEl('div', 'game-players', 'Barcos enemigos que quedan: ' + left + ' · tuyos: ' + FL_SHIPS.filter((l, k) => !flShipSunk(g['f' + my], g['s' + op], String(k + 1))).length));
        flBoard(box, '🎯 Mar enemigo' + (myTurn ? ' — ¡dispara!' : ''), g['f' + op], g['s' + my], false, myTurn ? (i) => playFleet(msg.id, i) : null);
        flBoard(box, '🌊 Tu mar', g['f' + my], g['s' + op], true, null);
        let st = g.status === 'playing' ? (myTurn ? '👉 Tu turno' : '⏳ Turno de ' + nameOfUid(g.turn)) : (g.winner === me ? '🎉 ¡Ganaste!' : '😅 Ganó ' + nameOfUid(g.winner));
        box.appendChild(mkEl('div', 'game-status', st));
        trackGameResult(msg, g.status === 'playing' ? 'playing' : 'finished', g.status === 'playing' ? '' : g.winner);
        if (g.status !== 'playing') box.appendChild(rematchBtn(msg));
        return;
    }
    if (g.kind === 'chk') {
        const flip = me === g.b, side = me === g.a ? 'r' : 'b';
        const ui = ui427[key] = ui427[key] || { sel: -1 };
        const myTurn = g.status === 'playing' && g.turn === me && isP;
        const moves = myTurn ? ckMoves(g.board, side) : [];
        const targets = ui.sel >= 0 ? moves.filter(m => m.from === ui.sel).map(m => m.to) : [];
        box.appendChild(mkEl('div', 'game-title', '⚫ Damas'));
        box.appendChild(mkEl('div', 'game-players', nameOfUid(g.a) + ' (rojas) · ' + nameOfUid(g.b) + ' (negras)'));
        ckBoardUi(box, g.board, flip, ui.sel, targets, (i) => {
            if (!myTurn) return;
            if (targets.indexOf(i) !== -1) { const from = ui.sel; ui.sel = -1; playChk(msg.id, from, i); return; }
            ui.sel = moves.some(m => m.from === i) ? i : -1; rerender();
        });
        let st = g.status === 'playing' ? (myTurn ? '👉 Tu turno' : '⏳ Turno de ' + nameOfUid(g.turn)) : (g.winner === me ? '🎉 ¡Ganaste!' : '😅 Ganó ' + nameOfUid(g.winner));
        box.appendChild(mkEl('div', 'game-status', st));
        trackGameResult(msg, g.status === 'playing' ? 'playing' : 'finished', g.status === 'playing' ? '' : g.winner);
        if (g.status !== 'playing') box.appendChild(rematchBtn(msg));
        return;
    }
    if (g.kind === 'chess') { chBuildChatBox(box, msg); return; }
    if (g.kind === 'escoba') { esBuildChatBox(box, msg); return; }
    if (g.kind === 'dom') {
        const my = me === g.a ? 'a' : 'b', op = my === 'a' ? 'b' : 'a';
        const ui = ui427[key] = ui427[key] || { sel: null };
        const myTurn = g.status === 'playing' && g.turn === me && isP;
        const hand = g['h' + my] || [], board = g.board || [], ends = domEnds(board);
        const canMove = hand.some(id => domSides(id, ends).length);
        box.appendChild(mkEl('div', 'game-title', '🎴 Dominó'));
        box.appendChild(mkEl('div', 'game-players', nameOfUid(other) + ' tiene ' + (g['h' + op] || []).length + ' fichas · quedan ' + (g.pile || []).length + ' para robar'));
        domBoardUi(box, board);
        if (isP) domHandUi(box, hand, board, myTurn, ui.sel, (id) => { ui.sel = id; rerender(); }, (id, side) => { ui.sel = null; playDom(msg.id, id, side); });
        if (myTurn && !canMove) {
            const b = mkEl('button', 'btn-login dom-draw', (g.pile || []).length ? '🎴 No tienes ficha: robar' : '⏭ No tienes ficha: pasar'); b.type = 'button';
            b.addEventListener('click', (e) => { e.stopPropagation(); if ((g.pile || []).length) drawDom(msg.id); else passDom(msg.id); });
            box.appendChild(b);
        }
        let st;
        if (g.status === 'playing') st = myTurn ? (canMove ? '👉 Tu turno' : '👉 Tu turno: no puedes colocar') : '⏳ Turno de ' + nameOfUid(g.turn);
        else st = g.status === 'draw' ? '🤝 Empate' : (g.winner === me ? '🎉 ¡Ganaste!' : '😅 Ganó ' + nameOfUid(g.winner));
        box.appendChild(mkEl('div', 'game-status', st));
        trackGameResult(msg, g.status === 'playing' ? 'playing' : 'finished', g.status === 'won' ? g.winner : '');
        if (g.status !== 'playing') box.appendChild(rematchBtn(msg));
        return;
    }
    if (g.kind === 'chain') {
        const words = Array.isArray(g.words) ? g.words : [];
        const myTurn = g.status === 'playing' && g.turn === me && isP;
        box.appendChild(mkEl('div', 'game-title', '🔗 Conecta palabras'));
        box.appendChild(mkEl('div', 'game-players', 'Di una palabra que empiece por la última letra de la anterior'));
        const list = mkEl('div', 'chain-list');
        words.slice(-6).forEach((w, i) => list.appendChild(mkEl('span', 'chain-word', w)));
        if (!words.length) list.appendChild(mkEl('span', 'chain-word', '(¡empieza con cualquier palabra!)'));
        box.appendChild(list);
        if (g.status === 'playing') box.appendChild(mkEl('div', 'chain-need', words.length ? 'Tiene que empezar por: ' + words[words.length - 1].slice(-1) : 'Cualquier letra'));
        if (myTurn) {
            if (full) {
                const row = mkEl('div', 'guess-input-row');
                const inp = mkEl('input', 'draw-guess-input'); inp.type = 'text'; inp.maxLength = 20; inp.placeholder = 'Tu palabra'; inp.autocomplete = 'off';
                const go = mkEl('button', 'guess-go', 'Enviar'); go.type = 'button';
                const send = () => { if (inp.value.trim()) playChain(msg.id, inp.value); };
                go.addEventListener('click', (e) => { e.stopPropagation(); send(); });
                inp.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); e.stopPropagation(); send(); } });
                row.appendChild(inp); row.appendChild(go); box.appendChild(row);
                const giveUp = mkEl('button', 'game-back', '🏳️ Me rindo'); giveUp.type = 'button';
                giveUp.addEventListener('click', (e) => { e.stopPropagation(); giveUpChain(msg.id); });
                box.appendChild(giveUp);
            } else box.appendChild(mkEl('div', 'game-mode-note', 'Pulsa «Pantalla completa» para escribir tu palabra.'));
        }
        let st;
        if (g.status === 'playing') st = myTurn ? '👉 Tu turno' : '⏳ Turno de ' + nameOfUid(g.turn);
        else st = g.loser === me ? '😅 Te has rendido: gana ' + nameOfUid(other) : '🎉 ¡Ganaste! ' + nameOfUid(g.loser) + ' se ha rendido';
        box.appendChild(mkEl('div', 'game-status', st));
        trackGameResult(msg, g.status === 'playing' ? 'playing' : 'finished', g.status === 'playing' ? '' : (g.loser === me ? '' : me));
        if (g.status !== 'playing') box.appendChild(rematchBtn(msg));
        return;
    }
    if (g.kind === 'pn') {
        const fing = g.fingers || {}, pickB = g.pickA === 'par' ? 'non' : 'par';
        const nm = (p) => p === 'par' ? 'Pares' : 'Nones';
        box.appendChild(mkEl('div', 'game-title', '✌️ Pares o nones'));
        box.appendChild(mkEl('div', 'game-players', nameOfUid(g.a) + ': ' + nm(g.pickA) + '  ·  ' + nameOfUid(g.b) + ': ' + nm(pickB)));
        if (g.status === 'playing' && isP) {
            if (fing[me] === undefined) {
                box.appendChild(mkEl('div', 'game-mode-note', '¿Cuántos dedos sacas?'));
                const row = mkEl('div', 'pn-row');
                for (let n = 0; n <= 5; n++) { const b = mkEl('button', 'pn-btn', ['✊', '☝️', '✌️', '🤟', '🖖', '🖐️'][n] + ' ' + n); b.type = 'button'; b.dataset.n = String(n); b.addEventListener('click', (e) => { e.stopPropagation(); playPn(msg.id, n); }); row.appendChild(b); }
                box.appendChild(row);
            } else box.appendChild(mkEl('div', 'game-status', '✅ Has sacado ' + fing[me] + '. ⏳ Esperando a ' + nameOfUid(other) + '…'));
        } else if (g.status === 'done') {
            const r = pnResult(fing[g.a], fing[g.b], g.pickA);
            box.appendChild(mkEl('div', 'pn-result', fing[g.a] + ' + ' + fing[g.b] + ' = ' + r.sum + '  →  ' + (r.par ? 'PARES' : 'NONES')));
            box.appendChild(mkEl('div', 'game-status', g.winner === me ? '🎉 ¡Ganaste!' : '😅 Ganó ' + nameOfUid(g.winner)));
            trackGameResult(msg, 'finished', g.winner);
            box.appendChild(rematchBtn(msg, '🔁 Otra vez'));
            return;
        }
        trackGameResult(msg, 'playing', '');
        return;
    }
    if (g.kind === 'coin') {
        box.appendChild(mkEl('div', 'game-title', g.mode === 'coin' ? '🪙 Cara o cruz' : (g.mode === 'd1' ? '🎲 Un dado' : '🎲 Dos dados')));
        const animate = !coinSeen.has(msg.id); coinSeen.add(msg.id);
        coinUi(box, g.mode, g.res, animate);
        box.appendChild(mkEl('div', 'game-players', 'Lanzado por ' + (g.by === me ? 'ti' : nameOfUid(g.by))));
        box.appendChild(rematchBtn(msg, '🔁 Lanzar otra vez'));
        return;
    }
    if (g.kind === 'qq') {
        const ui = ui427[key] = ui427[key] || { mode: 'ask', pending: -1 };
        const sec = g.sec || {}, log = Array.isArray(g.log) ? g.log : [];
        box.appendChild(mkEl('div', 'game-title', '🕵️ Quién es quién'));
        box.appendChild(mkEl('div', 'game-players', nameOfUid(g.a) + '  contra  ' + nameOfUid(g.b)));
        const phase = g.status === 'pick' ? 'pick' : (g.status === 'playing' ? 'play' : 'over');
        const crossed = qqLoadCross(msg.id);
        qqView(box, {
            phase: phase, mySecret: sec[me] !== undefined ? sec[me] : -1, ui: ui, crossed: crossed,
            log: log.map(e => ({ who: e.u === me ? 'me' : 'opp', q: e.q, r: e.r })),
            canPick: full && isP && g.status === 'pick' && sec[me] === undefined,
            canAct: g.status === 'playing' && g.turn === me && isP, interactive: full && isP && g.status !== 'won',
            onPick: (i) => playQqPick(msg.id, i), onAsk: (qi) => playQqAsk(msg.id, qi), onGuess: (ci) => playQqGuess(msg.id, ci),
            onCross: () => qqSaveCross(msg.id, crossed), rerender: rerender
        });
        let st;
        if (g.status === 'pick') st = sec[me] === undefined ? '👉 Elige tu personaje secreto' : '⏳ Esperando a ' + nameOfUid(other);
        else if (g.status === 'playing') st = g.turn === me ? (full ? '👉 Tu turno: pregunta o adivina' : '👉 Tu turno (abre la pantalla completa)') : '⏳ Turno de ' + nameOfUid(g.turn);
        else st = (g.winner === me ? '🎉 ¡Ganaste! ' : '😅 Ganó ' + nameOfUid(g.winner) + '. ') + 'Su personaje era ' + QQ_CHARS[sec[other]].e + ' ' + QQ_CHARS[sec[other]].n;
        box.appendChild(mkEl('div', 'game-status', st));
        trackGameResult(msg, g.status === 'won' ? 'finished' : 'playing', g.status === 'won' ? g.winner : '');
        if (g.status === 'won') box.appendChild(rematchBtn(msg));
        return;
    }
    if (g.kind === 'tod') {
        const myTurn = g.turn === me && isP, card = g.card;
        const ui = ui427[key] = ui427[key] || { assign: [-1, -1, -1, -1], cardKey: '' };
        box.appendChild(mkEl('div', 'game-title', '🔥 Verdad, reto y más'));
        box.appendChild(mkEl('div', 'game-players', 'Turno de ' + (g.turn === me ? 'ti' : nameOfUid(g.turn)) + ' · cartas jugadas: ' + (g.done || 0)));
        if (!card) {
            if (myTurn) {
                box.appendChild(mkEl('div', 'game-mode-note', 'Elige qué te toca:'));
                const row = mkEl('div', 'tod-choices');
                [['v', '🔍 Verdad'], ['r', '💪 Reto'], ['m', '💘 Mata, salva, besa o casa']].forEach(([t, l]) => {
                    const b = mkEl('button', 'game-choice tod-choice', l); b.type = 'button'; b.dataset.t = t;
                    b.addEventListener('click', (e) => { e.stopPropagation(); playTodChoose(msg.id, t); });
                    row.appendChild(b);
                });
                box.appendChild(row);
            } else box.appendChild(mkEl('div', 'game-status', '⏳ ' + nameOfUid(g.turn) + ' está eligiendo…'));
            return;
        }
        if (ui.cardKey !== (g.done || 0) + ':' + card.t) { ui.cardKey = (g.done || 0) + ':' + card.t; ui.assign = [-1, -1, -1, -1]; }
        todCardUi(box, card, myTurn, ui.assign, (k, ai) => { ui.assign[k] = ui.assign[k] === ai ? -1 : ai; rerender(); }, rerender);
        if (myTurn && card.t === 'm' && !card.pick && ui.assign.every(x => x >= 0) && new Set(ui.assign).size === 4) {
            const ok = mkEl('button', 'btn-login', '✅ Enseñar mi elección'); ok.type = 'button';
            ok.addEventListener('click', (e) => { e.stopPropagation(); playTodPick(msg.id, ui.assign.join('')); });
            box.appendChild(ok);
        }
        if (myTurn && (card.t !== 'm' || card.pick)) {
            const next = mkEl('button', 'btn-login tod-next', card.t === 'm' ? '➡️ Siguiente turno' : '✅ Hecho, le toca al otro'); next.type = 'button';
            next.addEventListener('click', (e) => { e.stopPropagation(); playTodNext(msg.id); });
            box.appendChild(next);
        }
        if (!myTurn) box.appendChild(mkEl('div', 'game-status', '💬 Respondeos en el chat'));
        else if (card.t !== 'm') box.appendChild(mkEl('div', 'game-mode-note', '💬 Responde o hazlo en el chat y pulsa «Hecho».'));
        return;
    }
}

// ───── Contra la IA / solo ─────
function localFleet(body, laterRaw) {
    let gen = 0;
    const later = (fn, ms) => { const g = gen; laterRaw(() => { if (g === gen) fn(); }, ms); };
    const lv = levelSelect(() => start());
    let pf, af, ps, as, turn, over, queue, msg;
    function start() { gen++; pf = flNewFleet(); af = flNewFleet(); ps = emptyStr(64); as = emptyStr(64); turn = 'me'; over = ''; queue = []; msg = '👉 Empiezas tú: toca el mar enemigo'; draw(); }
    function draw() {
        body.innerHTML = ''; body.appendChild(lv.row);
        const left = FL_SHIPS.filter((l, k) => !flShipSunk(af, ps, String(k + 1))).length;
        body.appendChild(mkEl('div', 'game-players', 'Barcos enemigos: ' + left + ' · tuyos: ' + FL_SHIPS.filter((l, k) => !flShipSunk(pf, as, String(k + 1))).length));
        flBoard(body, '🎯 Mar enemigo', af, ps, false, (turn === 'me' && !over) ? shoot : null);
        flBoard(body, '🌊 Tu mar', pf, as, true, null);
        body.appendChild(mkEl('div', 'game-status', over === 'me' ? '🎉 ¡Hundiste toda la flota!' : (over === 'ai' ? '😅 La IA hundió tu flota' : msg)));
        if (over) body.appendChild(playAgainBtn(start));
    }
    function shoot(i) {
        if (turn !== 'me' || over || ps[i] !== '-') return;
        const r = flShoot(af, ps, i); ps = r.shots;
        msg = r.sunk ? '💥 ¡Hundido! ⏳ Turno de la IA…' : (r.hit ? '🔥 ¡Tocado! ⏳ Turno de la IA…' : '💧 Agua. ⏳ Turno de la IA…');
        if (r.win) { over = 'me'; draw(); localWin('fleet'); return; }
        turn = 'ai'; draw(); later(aiShoot, 700);
    }
    function aiShoot() {
        const lvl = lv.get(); let i = -1;
        if (lvl !== 'easy') { while (queue.length && i < 0) { const c = queue.shift(); if (as[c] === '-') i = c; } }
        if (i < 0) {
            const free = []; for (let k = 0; k < 64; k++) if (as[k] === '-') free.push(k);
            const par = free.filter(k => (Math.floor(k / 8) + k % 8) % 2 === 0);
            i = pickOne(lvl === 'hard' && par.length ? par : free);
        }
        const r = flShoot(pf, as, i); as = r.shots;
        if (r.hit && lvl !== 'easy') { const x = i % 8, y = Math.floor(i / 8); [[x - 1, y], [x + 1, y], [x, y - 1], [x, y + 1]].forEach(p => { if (p[0] >= 0 && p[0] < 8 && p[1] >= 0 && p[1] < 8) queue.push(p[1] * 8 + p[0]); }); }
        msg = '👉 Tu turno (la IA ' + (r.sunk ? 'ha hundido un barco' : (r.hit ? 'ha tocado un barco' : 'ha fallado')) + ')';
        if (r.win) { over = 'ai'; draw(); return; }
        turn = 'me'; draw();
    }
    start();
}
function localChk(body, laterRaw) {
    let gen = 0;
    const later = (fn, ms) => { const g = gen; laterRaw(() => { if (g === gen) fn(); }, ms); };
    const lv = levelSelect(() => start());
    let board, turn, over, sel, msg;
    function start() { gen++; board = ckInit(); turn = 'r'; over = ''; sel = -1; msg = '👉 Empiezas tú (rojas)'; draw(); }
    function draw() {
        body.innerHTML = ''; body.appendChild(lv.row);
        const moves = (turn === 'r' && !over) ? ckMoves(board, 'r') : [];
        const targets = sel >= 0 ? moves.filter(m => m.from === sel).map(m => m.to) : [];
        ckBoardUi(body, board, false, sel, targets, (i) => {
            if (turn !== 'r' || over) return;
            if (targets.indexOf(i) !== -1) { const mv = moves.find(m => m.from === sel && m.to === i); sel = -1; board = ckApply(board, mv); afterMove('r'); return; }
            sel = moves.some(m => m.from === i) ? i : -1; draw();
        });
        body.appendChild(mkEl('div', 'game-status', over === 'me' ? '🎉 ¡Ganaste!' : (over === 'ai' ? '😅 Ganó la IA' : msg)));
        if (over) body.appendChild(playAgainBtn(start));
    }
    function afterMove(who) {
        const opp = who === 'r' ? 'b' : 'r';
        if (!ckMoves(board, opp).length) { over = who === 'r' ? 'me' : 'ai'; draw(); if (over === 'me') localWin('chk'); return; }
        turn = opp; msg = turn === 'r' ? '👉 Tu turno' : '🤖 Turno de la IA…'; draw();
        if (turn === 'b') later(() => { const mv = ckAi(board, 'b', lv.get()); board = ckApply(board, mv); afterMove('b'); }, 650);
    }
    start();
}
function localDom(body, laterRaw) {
    let gen = 0;
    const later = (fn, ms) => { const g = gen; laterRaw(() => { if (g === gen) fn(); }, ms); };
    const lv = levelSelect(() => start());
    let hm, ha, pile, board, turn, passes, over, sel, msg;
    function start() {
        gen++; const d = domDeal('me', 'ai'); hm = d.ha; ha = d.hb; pile = d.pile; board = []; turn = d.starter; passes = 0; over = ''; sel = null;
        msg = turn === 'me' ? '👉 Empiezas tú (tienes la ficha más alta)' : '🤖 Empieza la IA (tiene la ficha más alta)'; draw();
        if (turn === 'ai') later(aiTurn, 800);
    }
    function canMove(h) { const e = domEnds(board); return h.some(id => domSides(id, e).length); }
    function draw() {
        body.innerHTML = ''; body.appendChild(lv.row);
        body.appendChild(mkEl('div', 'game-players', 'La IA tiene ' + ha.length + ' fichas · quedan ' + pile.length + ' para robar'));
        domBoardUi(body, board);
        domHandUi(body, hm, board, turn === 'me' && !over, sel, (id) => { sel = id; draw(); }, (id, side) => { sel = null; place('me', id, side); });
        if (turn === 'me' && !over && !canMove(hm)) {
            const b = mkEl('button', 'btn-login dom-draw', pile.length ? '🎴 No tienes ficha: robar' : '⏭ No tienes ficha: pasar'); b.type = 'button';
            b.addEventListener('click', () => { if (pile.length) { hm.push(pile.shift()); draw(); } else pass('me'); });
            body.appendChild(b);
        }
        body.appendChild(mkEl('div', 'game-status', over === 'me' ? '🎉 ¡Ganaste!' : over === 'ai' ? '😅 Ganó la IA' : over === 'draw' ? '🤝 Empate' : msg));
        if (over) body.appendChild(playAgainBtn(start));
    }
    function place(who, id, side) {
        const h = who === 'me' ? hm : ha; h.splice(h.indexOf(id), 1);
        board = domPlace(board, id, side); passes = 0;
        if (!h.length) { over = who; draw(); if (who === 'me') localWin('dom'); return; }
        next(who === 'me' ? 'ai' : 'me');
    }
    function pass(who) {
        passes++;
        if (passes >= 2) { const pm = domPips(hm), pa = domPips(ha); over = pm === pa ? 'draw' : (pm < pa ? 'me' : 'ai'); draw(); if (over === 'me') localWin('dom'); return; }
        next(who === 'me' ? 'ai' : 'me');
    }
    function next(t) { turn = t; msg = t === 'me' ? '👉 Tu turno' : '🤖 Turno de la IA…'; draw(); if (t === 'ai') later(aiTurn, 800); }
    function aiTurn() {
        if (over) return;
        const mv = domAi(ha, board, lv.get());
        if (mv) { place('ai', mv.id, mv.side); return; }
        if (pile.length) { ha.push(pile.shift()); draw(); later(aiTurn, 600); return; }
        pass('ai');
    }
    start();
}
function localChain(body, laterRaw) {
    let gen = 0;
    const later = (fn, ms) => { const g = gen; laterRaw(() => { if (g === gen) fn(); }, ms); };
    const lv = levelSelect(() => start());
    let words, over, msg;
    function start() { gen++; words = []; over = ''; msg = '👉 Empiezas tú: di cualquier palabra'; draw(); }
    function draw() {
        body.innerHTML = ''; body.appendChild(lv.row);
        body.appendChild(mkEl('div', 'game-players', 'Di una palabra que empiece por la última letra de la anterior'));
        const list = mkEl('div', 'chain-list'); words.slice(-8).forEach(w => list.appendChild(mkEl('span', 'chain-word', w)));
        body.appendChild(list);
        if (!over) {
            body.appendChild(mkEl('div', 'chain-need', words.length ? 'Tiene que empezar por: ' + words[words.length - 1].slice(-1) : 'Cualquier letra'));
            const row = mkEl('div', 'guess-input-row');
            const inp = mkEl('input', 'draw-guess-input'); inp.type = 'text'; inp.maxLength = 20; inp.placeholder = 'Tu palabra'; inp.autocomplete = 'off';
            const go = mkEl('button', 'guess-go', 'Enviar'); go.type = 'button';
            const send = () => { if (inp.value.trim()) submit(inp.value); };
            go.addEventListener('click', send);
            inp.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); send(); } });
            row.appendChild(inp); row.appendChild(go); body.appendChild(row);
            const giveUp = mkEl('button', 'game-back', '🏳️ Me rindo'); giveUp.type = 'button';
            giveUp.addEventListener('click', () => { over = 'ai'; draw(); });
            body.appendChild(giveUp);
        }
        body.appendChild(mkEl('div', 'game-status', over === 'me' ? '🎉 ¡Ganaste! A la IA no se le ocurre nada' : over === 'ai' ? '😅 Ganó la IA' : msg));
        if (over) body.appendChild(playAgainBtn(start));
    }
    function submit(raw) {
        if (over) return;
        const chk = chainCheck(words, raw);
        if (!chk.ok) { showToast(chk.msg, 2200); return; }
        words.push(chk.word); msg = '🤖 Pensando…'; draw();
        later(() => {
            const w = chainAiWord(words, lv.get());
            if (!w) { over = 'me'; draw(); localWin('chain'); return; }
            words.push(w); msg = '👉 Tu turno'; draw();
        }, 700);
    }
    start();
}
function localPn(body, laterRaw) {
    let score, pick, round, last;
    function start() { score = { me: 0, ai: 0 }; pick = ''; last = null; draw(); }
    function draw() {
        body.innerHTML = '';
        body.appendChild(mkEl('div', 'game-players', 'Tú ' + score.me + '  ·  IA ' + score.ai + '  (gana quien llegue a 3)'));
        if (score.me >= 3 || score.ai >= 3) {
            body.appendChild(mkEl('div', 'game-status', score.me >= 3 ? '🎉 ¡Ganaste la partida!' : '😅 Ganó la IA'));
            body.appendChild(playAgainBtn(start)); return;
        }
        if (!pick) {
            body.appendChild(mkEl('div', 'game-mode-note', '¿Qué eliges?'));
            const row = mkEl('div', 'pn-row');
            [['par', '✌️ Pares'], ['non', '☝️ Nones']].forEach(([k, t]) => { const b = mkEl('button', 'pn-btn pn-pick', t); b.type = 'button'; b.dataset.pick = k; b.addEventListener('click', () => { pick = k; draw(); }); row.appendChild(b); });
            body.appendChild(row); return;
        }
        body.appendChild(mkEl('div', 'game-mode-note', 'Tú: ' + (pick === 'par' ? 'Pares' : 'Nones') + ' · IA: ' + (pick === 'par' ? 'Nones' : 'Pares') + '. ¿Cuántos dedos sacas?'));
        const row = mkEl('div', 'pn-row');
        for (let n = 0; n <= 5; n++) { const b = mkEl('button', 'pn-btn', ['✊', '☝️', '✌️', '🤟', '🖖', '🖐️'][n] + ' ' + n); b.type = 'button'; b.dataset.n = String(n); b.addEventListener('click', () => play(n)); row.appendChild(b); }
        body.appendChild(row);
        if (last) body.appendChild(mkEl('div', 'pn-result', last));
    }
    function play(n) {
        const ai = ranInt(6), r = pnResult(n, ai, pick);
        last = 'Tú ' + n + ' + IA ' + ai + ' = ' + r.sum + ' → ' + (r.par ? 'PARES' : 'NONES') + (r.aWins ? '  ✅ punto para ti' : '  ❌ punto para la IA');
        if (r.aWins) score.me++; else score.ai++;
        if (score.me >= 3) localWin('pn');
        draw();
    }
    start();
}
function localCoin(body) {
    const hist = []; let cur = null;
    function draw() {
        body.innerHTML = '';
        const row = mkEl('div', 'pn-row');
        [['coin', '🪙 Cara o cruz'], ['d1', '🎲 Un dado'], ['d2', '🎲🎲 Dos dados']].forEach(([k, t]) => {
            const b = mkEl('button', 'pn-btn coin-roll', t); b.type = 'button'; b.dataset.mode = k;
            b.addEventListener('click', () => { const res = coinRoll(k); cur = { mode: k, res: res }; hist.unshift(coinFace(k, res).text); if (hist.length > 8) hist.pop(); draw(); });
            row.appendChild(b);
        });
        body.appendChild(row);
        if (cur) { const box = mkEl('div', 'coin-box'); coinUi(box, cur.mode, cur.res, true); body.appendChild(box); }
        else body.appendChild(mkEl('div', 'game-mode-note', 'Elige qué quieres lanzar.'));
        if (hist.length) body.appendChild(mkEl('div', 'local-note', 'Últimos: ' + hist.join(' · ')));
    }
    draw();
}
function localQq(body, laterRaw) {
    let gen = 0;
    const later = (fn, ms) => { const g = gen; laterRaw(() => { if (g === gen) fn(); }, ms); };
    const lv = levelSelect(() => start());
    let mySecret, aiSecret, log, aiLog, crossed, ui, over, msg, myTurn;
    function start() { gen++; mySecret = -1; aiSecret = ranInt(QQ_CHARS.length); log = []; aiLog = []; crossed = new Set(); ui = { mode: 'ask', pending: -1 }; over = ''; myTurn = true; msg = ''; draw(); }
    function draw() {
        body.innerHTML = ''; body.appendChild(lv.row);
        qqView(body, {
            phase: mySecret < 0 ? 'pick' : 'play', mySecret: mySecret, ui: ui, crossed: crossed, log: log.map(e => ({ who: e.who, q: e.q, r: e.r })),
            canPick: mySecret < 0, canAct: myTurn && !over, interactive: !over,
            onPick: (i) => { mySecret = i; msg = '👉 Tu turno: pregunta o adivina'; draw(); },
            onAsk: (qi) => { if (!myTurn || over) return; log.push({ who: 'me', q: qi, r: qqAnswer(aiSecret, qi) }); myTurn = false; msg = '🤖 Turno de la IA…'; draw(); later(aiTurn, 800); },
            onGuess: (ci) => { if (!myTurn || over) return; over = ci === aiSecret ? 'me' : 'ai'; draw(); if (over === 'me') localWin('qq'); },
            onCross: () => { }, rerender: draw
        });
        body.appendChild(mkEl('div', 'game-status', over === 'me' ? '🎉 ¡Era ' + QQ_CHARS[aiSecret].e + ' ' + QQ_CHARS[aiSecret].n + '! ¡Ganaste!' : (over === 'ai' ? '😅 ' + (aiLog.guess ? 'La IA ha adivinado tu personaje' : 'Fallaste: era ' + QQ_CHARS[aiSecret].e + ' ' + QQ_CHARS[aiSecret].n) : (mySecret < 0 ? '👉 Elige tu personaje secreto' : msg))));
        if (over) body.appendChild(playAgainBtn(start));
    }
    function aiTurn() {
        if (over) return;
        const cands = qqCandidates(aiLog.map(e => ({ q: e.q, r: e.r })));
        const lvl = lv.get();
        if (cands.length <= 1 || (lvl === 'easy' && aiLog.length >= 6 && Math.random() < 0.5)) {
            const guess = cands.length ? cands[0] : ranInt(QQ_CHARS.length);
            if (guess === mySecret) { aiLog.guess = true; over = 'ai'; } else { over = 'me'; }
            draw(); if (over === 'me') localWin('qq'); return;
        }
        let qi = lvl === 'easy' ? pickOne(QQ_Q.map((q, i) => i).filter(i => !aiLog.some(e => e.q === i))) : qqAiQuestion(cands, aiLog.map(e => e.q));
        if (qi === undefined || qi < 0) qi = ranInt(QQ_Q.length);
        const r = qqAnswer(mySecret, qi);
        aiLog.push({ q: qi, r: r }); log.push({ who: 'opp', q: qi, r: r });
        myTurn = true; msg = '👉 Tu turno'; draw();
    }
    start();
}
function localTod(body) {
    let card = null, assign = [-1, -1, -1, -1], count = 0;
    function draw() {
        body.innerHTML = '';
        body.appendChild(mkEl('div', 'game-players', 'Cartas: ' + count + ' · ¡Practica solo o con tus amigos delante!'));
        if (!card) {
            const row = mkEl('div', 'tod-choices');
            [['v', '🔍 Verdad'], ['r', '💪 Reto'], ['m', '💘 Mata, salva, besa o casa']].forEach(([t, l]) => {
                const b = mkEl('button', 'game-choice tod-choice', l); b.type = 'button'; b.dataset.t = t;
                b.addEventListener('click', () => { card = todNewCard(t); assign = [-1, -1, -1, -1]; draw(); });
                row.appendChild(b);
            });
            body.appendChild(row); return;
        }
        todCardUi(body, card, true, assign, (k, ai) => { assign[k] = assign[k] === ai ? -1 : ai; if (assign.every(x => x >= 0) && new Set(assign).size === 4) card.pick = assign.join(''); draw(); }, draw);
        if (card.t !== 'm' || card.pick) {
            const next = mkEl('button', 'btn-login tod-next', '➡️ Otra carta'); next.type = 'button';
            next.addEventListener('click', () => { card = null; count++; draw(); });
            body.appendChild(next);
        }
    }
    draw();
}
function localMole(body, laterRaw) {
    let gen = 0;
    const later = (fn, ms) => { const g = gen; laterRaw(() => { if (g === gen) fn(); }, ms); };
    const lv = levelSelect(() => start());
    const DUR = 30, GOAL = { easy: 15, normal: 20, hard: 25 };
    let score, time, active, running, ended;
    const bestKey = () => 'chatsek-mole-best-' + lv.get();
    const best = () => { try { return Number(localStorage.getItem(bestKey())) || 0; } catch (e) { return 0; } };
    function start() { gen++; score = 0; time = DUR; active = -1; running = false; ended = false; draw(); }
    function hideMs() { return { easy: 1100, normal: 800, hard: 560 }[lv.get()]; }
    function begin() { running = true; draw(); later(tick, 1000); spawn(); }
    function tick() { if (!running) return; time--; if (time <= 0) { finish(); return; } draw(); later(tick, 1000); }
    function spawn() {
        if (!running) return;
        let h; do { h = ranInt(9); } while (h === active);
        active = h; draw();
        const mine = h; later(() => { if (running && active === mine) { active = -1; draw(); later(spawn, 150 + ranInt(250)); } }, hideMs());
    }
    function finish() {
        running = false; ended = true; active = -1;
        const rec = best(); let newRec = false;
        if (score > rec) { newRec = true; try { localStorage.setItem(bestKey(), String(score)); } catch (e) { } }
        draw();
        body.appendChild(mkEl('div', 'game-status', (newRec ? '🏆 ¡Nuevo récord! ' : '') + '¡Tiempo! Has dado a ' + score + ' topos'));
        if (score >= GOAL[lv.get()]) { body.appendChild(mkEl('div', 'game-mode-note', '🎉 ¡Has superado el objetivo (' + GOAL[lv.get()] + ')!')); localWin('mole'); }
        body.appendChild(playAgainBtn(start));
    }
    function hit(i) { if (!running || i !== active) return; score++; active = -1; draw(); later(spawn, 120 + ranInt(200)); }
    function draw() {
        body.innerHTML = ''; body.appendChild(lv.row);
        body.appendChild(mkEl('div', 'game-players', '⏱ ' + time + ' s  ·  🐹 ' + score + '  ·  🏆 Récord: ' + best() + '  ·  Objetivo: ' + GOAL[lv.get()]));
        const grid = mkEl('div', 'mole-grid');
        for (let i = 0; i < 9; i++) {
            const b = mkEl('button', 'mole-hole' + (i === active ? ' up' : ''), i === active ? '🐹' : '🕳️'); b.type = 'button'; b.dataset.i = String(i);
            b.addEventListener('pointerdown', (e) => { e.preventDefault(); hit(i); });
            b.addEventListener('click', (e) => { e.preventDefault(); });
            grid.appendChild(b);
        }
        body.appendChild(grid);
        if (!running && !ended) { const go = mkEl('button', 'btn-login local-again mole-go', '▶️ ¡Empezar!'); go.type = 'button'; go.addEventListener('click', begin); body.appendChild(go); }
    }
    start();
}

// ───── Sudoku ─────
function sdkSolve(grid, limit, randomize) {
    const rows = new Array(9).fill(0), cols = new Array(9).fill(0), boxes = new Array(9).fill(0), g = grid.slice();
    const bx = (i) => Math.floor(Math.floor(i / 9) / 3) * 3 + Math.floor((i % 9) / 3);
    for (let i = 0; i < 81; i++) if (g[i]) { const b = 1 << g[i]; rows[Math.floor(i / 9)] |= b; cols[i % 9] |= b; boxes[bx(i)] |= b; }
    let count = 0, solution = null;
    function rec() {
        let best = -1, bestMask = 0, bestN = 10;
        for (let i = 0; i < 81; i++) {
            if (g[i]) continue;
            const mask = ~(rows[Math.floor(i / 9)] | cols[i % 9] | boxes[bx(i)]) & 0x3FE;
            let n = 0, mm = mask; while (mm) { n++; mm &= mm - 1; }
            if (n < bestN) { bestN = n; best = i; bestMask = mask; if (n <= 1) break; }
        }
        if (best === -1) { count++; if (!solution) solution = g.slice(); return count >= limit; }
        if (bestN === 0) return false;
        let vals = []; for (let v = 1; v <= 9; v++) if (bestMask & (1 << v)) vals.push(v);
        if (randomize) vals = shuffled(vals);
        const r = Math.floor(best / 9), c = best % 9, b = bx(best);
        for (const v of vals) {
            const bit = 1 << v; g[best] = v; rows[r] |= bit; cols[c] |= bit; boxes[b] |= bit;
            if (rec()) return true;
            g[best] = 0; rows[r] &= ~bit; cols[c] &= ~bit; boxes[b] &= ~bit;
        }
        return false;
    }
    rec();
    return { count: count, solution: solution };
}
function sdkGen(clues) {
    const full = sdkSolve(new Array(81).fill(0), 1, true).solution;
    const puzzle = full.slice(); const order = shuffled(Array.from({ length: 81 }, (_, i) => i));
    let removed = 0; const target = 81 - clues;
    for (const i of order) {
        if (removed >= target) break;
        const keep = puzzle[i]; puzzle[i] = 0;
        if (sdkSolve(puzzle, 2, false).count !== 1) puzzle[i] = keep; else removed++;
    }
    return { puzzle: puzzle, solution: full };
}
document.addEventListener('keydown', (e) => {
    if (!sdkKey || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.target && /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) return;
    sdkKey(e);
});
function localSdk(body, laterRaw) {
    let gen = 0;
    const later = (fn, ms) => { const g = gen; laterRaw(() => { if (g === gen) fn(); }, ms); };
    const lv = levelSelect(() => start());
    const CLUES = { easy: 40, normal: 32, hard: 27 };
    let puz, sol, cur, sel, hints, secs, done, timerEl;
    const bestKey = () => 'chatsek-sdk-best-' + lv.get();
    function fmt(s) { return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0'); }
    function start() {
        gen++;
        const p = sdkGen(CLUES[lv.get()]); puz = p.puzzle; sol = p.solution; cur = puz.slice(); sel = -1; hints = 0; secs = 0; done = false;
        draw(); later(tick, 1000);
    }
    function tick() { if (done) return; secs++; if (timerEl) timerEl.textContent = '⏱ ' + fmt(secs); later(tick, 1000); }
    function setVal(v) {
        if (done || sel < 0 || puz[sel]) return;
        cur[sel] = v; draw();
        if (cur.every((x, i) => x === sol[i])) finish();
    }
    function finish() {
        done = true; draw();
        let rec = 0; try { rec = Number(localStorage.getItem(bestKey())) || 0; } catch (e) { }
        const newRec = !rec || secs < rec; if (newRec) { try { localStorage.setItem(bestKey(), String(secs)); } catch (e) { } }
        body.appendChild(mkEl('div', 'game-status', (newRec ? '🏆 ¡Récord! ' : '🎉 ') + '¡Sudoku completado en ' + fmt(secs) + '!'));
        body.appendChild(playAgainBtn(start)); localWin('sdk');
    }
    function draw() {
        body.innerHTML = ''; body.appendChild(lv.row);
        const info = mkEl('div', 'game-players'); timerEl = mkEl('span', 'sdk-timer', '⏱ ' + fmt(secs)); info.appendChild(timerEl);
        let rec = 0; try { rec = Number(localStorage.getItem(bestKey())) || 0; } catch (e) { }
        info.appendChild(document.createTextNode('  ·  Pistas: ' + hints + '/3' + (rec ? '  ·  🏆 ' + fmt(rec) : ''))); body.appendChild(info);
        const grid = mkEl('div', 'sdk-grid');
        const sv = sel >= 0 ? cur[sel] : 0;
        for (let i = 0; i < 81; i++) {
            const r = Math.floor(i / 9), c = i % 9, v = cur[i];
            let cls = 'sdk-cell';
            if (puz[i]) cls += ' given';
            if (i === sel) cls += ' sel';
            else if (sel >= 0 && (Math.floor(sel / 9) === r || sel % 9 === c || (Math.floor(Math.floor(sel / 9) / 3) === Math.floor(r / 3) && Math.floor((sel % 9) / 3) === Math.floor(c / 3)))) cls += ' peer';
            if (v && sv && v === sv && i !== sel) cls += ' same';
            if (v && !puz[i] && v !== sol[i]) cls += ' wrong';
            if (c === 2 || c === 5) cls += ' br'; if (r === 2 || r === 5) cls += ' bb';
            const b = mkEl('button', cls, v ? String(v) : ''); b.type = 'button'; b.dataset.i = String(i);
            b.addEventListener('click', () => { sel = i; draw(); });
            grid.appendChild(b);
        }
        body.appendChild(grid);
        if (!done) {
            const pad = mkEl('div', 'sdk-pad');
            for (let n = 1; n <= 9; n++) { const b = mkEl('button', 'sdk-num', String(n)); b.type = 'button'; b.dataset.n = String(n); b.addEventListener('click', () => setVal(n)); pad.appendChild(b); }
            const er = mkEl('button', 'sdk-num sdk-erase', '⌫'); er.type = 'button'; er.addEventListener('click', () => setVal(0)); pad.appendChild(er);
            body.appendChild(pad);
            const hint = mkEl('button', 'game-rematch sdk-hint', '💡 Pista (' + (3 - hints) + ' restantes)'); hint.type = 'button';
            hint.addEventListener('click', () => { if (hints >= 3 || sel < 0 || puz[sel] || cur[sel] === sol[sel]) { showToast(hints >= 3 ? 'Ya has usado las 3 pistas.' : 'Toca primero una casilla vacía o equivocada.', 2000); return; } hints++; setVal(sol[sel]); });
            body.appendChild(hint);
        }
    }
    sdkKey = (e) => {
        if (done) return;
        if (e.key >= '1' && e.key <= '9') { e.preventDefault(); setVal(Number(e.key)); }
        else if (e.key === 'Backspace' || e.key === 'Delete' || e.key === '0') { e.preventDefault(); setVal(0); }
        else if (e.key.indexOf('Arrow') === 0) {
            e.preventDefault(); if (sel < 0) sel = 0;
            else { const r = Math.floor(sel / 9), c = sel % 9; const nr = Math.max(0, Math.min(8, r + (e.key === 'ArrowDown' ? 1 : e.key === 'ArrowUp' ? -1 : 0))), nc = Math.max(0, Math.min(8, c + (e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0))); sel = nr * 9 + nc; }
            draw();
        }
    };
    start();
}
