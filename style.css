:root {
    --bg-color: #f5faff;
    --bg-panel: #ffffff;
    --bg-hover: #e3f2fd;
    --primary: #42A5F5;
    --primary-dark: #1E88E5;
    --text-primary: #1a2a3a;
    --text-secondary: #5a7a9a;
    --border-color: #b3d9ff;
    --msg-in: #ffffff;
    --msg-out: #42A5F5;
    --msg-text: #ffffff;
    --input-bg: #eaf4ff;
    --error: #f43f5e;
    --app-bg: #ddeeff;
}

* {
    margin: 0;
    padding: 0;
    box-sizing: border-box;
    font-family: 'Inter', sans-serif;
}

body {
    background-color: var(--app-bg);
    color: var(--text-primary);
    height: 100vh;
    height: 100dvh;
    display: flex;
    justify-content: center;
    align-items: center;
    overflow: hidden;
    overscroll-behavior: none;
    /* Prevent iOS bounce scroll that can reveal screens behind the active one */
    -webkit-overflow-scrolling: auto;
    position: fixed;
    width: 100%;
    top: 0;
    left: 0;
}

/* Screens */
.screen {
    display: none;
    visibility: hidden;
    width: 100%;
    height: 100%;
    animation: fadeIn 0.4s ease;
    position: absolute;
    top: 0;
    left: 0;
}

.screen.active {
    display: flex;
    visibility: visible;
    justify-content: center;
    align-items: center;
    position: relative;
}

/* Animations */
@keyframes fadeIn {
    from {
        opacity: 0;
        transform: scale(0.98);
    }

    to {
        opacity: 1;
        transform: scale(1);
    }
}

@keyframes slideUp {
    from {
        opacity: 0;
        transform: translateY(20px);
    }

    to {
        opacity: 1;
        transform: translateY(0);
    }
}

/* --- Login Screen --- */
#login-screen {
    background: linear-gradient(135deg, #ddeeff 0%, #c5e8ff 100%);
    position: relative;
}

#login-screen::before {
    content: '';
    position: absolute;
    top: 0;
    left: 0;
    width: 100%;
    height: 300px;
    background: linear-gradient(135deg, #42A5F5 0%, #1E88E5 100%);
    z-index: 0;
}

.login-container {
    background-color: var(--bg-panel);
    width: 100%;
    max-width: 400px;
    padding: 40px;
    border-radius: 12px;
    box-shadow: 0 17px 50px 0 rgba(11, 20, 26, .19), 0 12px 15px 0 rgba(11, 20, 26, .24);
    z-index: 1;
    display: flex;
    flex-direction: column;
    gap: 30px;
    animation: slideUp 0.5s ease 0.2s both;
}

.logo-container {
    text-align: center;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 10px;
}

.logo-container i {
    font-size: 60px;
    color: var(--primary);
    margin-bottom: 10px;
}

.logo-container h1 {
    font-size: 24px;
    font-weight: 500;
}

.logo-container p {
    color: var(--text-secondary);
    font-size: 14px;
}

#login-form {
    display: flex;
    flex-direction: column;
    gap: 20px;
}

.input-group {
    position: relative;
    display: flex;
    align-items: center;
}

.input-group i {
    position: absolute;
    left: 15px;
    color: var(--text-secondary);
    font-size: 16px;
}

.input-group input {
    width: 100%;
    padding: 15px 15px 15px 45px;
    border-radius: 8px;
    border: 1px solid var(--border-color);
    background-color: var(--bg-color);
    color: var(--text-primary);
    font-size: 15px;
    transition: all 0.3s ease;
    outline: none;
}

.input-group input:focus {
    border-color: var(--primary);
    box-shadow: 0 0 0 2px rgba(0, 168, 132, 0.2);
}

.error-message {
    color: var(--error);
    font-size: 13px;
    text-align: center;
    display: none;
}

.error-message.show {
    display: block;
    animation: fadeIn 0.3s;
}

.auth-buttons {
    display: flex;
    flex-direction: column;
    gap: 10px;
}

.btn-secondary {
    background-color: transparent;
    color: var(--primary);
    border: 1px solid var(--primary);
    padding: 12px;
    border-radius: 8px;
    font-size: 14px;
    font-weight: 500;
    cursor: pointer;
    transition: all 0.3s;
}

.btn-secondary:hover {
    background-color: rgba(0, 168, 132, 0.1);
}

.role-badge {
    font-size: 10px;
    padding: 2px 6px;
    border-radius: 4px;
    background-color: var(--bg-hover);
    color: var(--text-secondary);
    margin-left: 10px;
    text-transform: uppercase;
}

/* --- Responsive Design --- */

@media (max-width: 768px) {
    .app-container {
        width: 100%;
        height: 100vh;
        height: 100dvh;
        border-radius: 0;
    }

    /* ── Fix: sidebar encuadre en iPhone (notch / Dynamic Island / home bar) ── */
    .sidebar {
        width: 100%;
        max-width: 100%;
        min-width: 100%;
        height: 100vh;
        height: 100dvh;
        transition: transform 0.3s ease;
        padding-top: env(safe-area-inset-top);
        padding-bottom: env(safe-area-inset-bottom);
        padding-left: env(safe-area-inset-left);
        padding-right: env(safe-area-inset-right);
        box-sizing: border-box;
        overflow: hidden;
    }

    .sidebar-header {
        flex-shrink: 0;
    }

    .contact-list {
        flex: 1;
        overflow-y: auto;
        -webkit-overflow-scrolling: touch;
    }

    .sidebar-footer {
        flex-shrink: 0;
    }

    .main-chat {
        display: none;
        /* Hidden by default on mobile */
        width: 100%;
    }

    /* Logic to show chat and hide sidebar on mobile.
       IMPORTANT: only ONE element (.main-chat) is position:fixed and full-screen.
       Header and input are normal flex children inside it (flex-shrink:0) —
       NOT independently fixed — to avoid stacked fixed layers that can leave
       an invisible touch-blocking strip on some iPhone screen sizes (e.g. 17 Pro). */
    .app-container.show-chat .main-chat {
        display: flex;
        flex-direction: column;
        width: 100%;
        height: 100vh;
        height: 100dvh;
        position: fixed;
        top: 0;
        left: 0;
        right: 0;
        bottom: 0;
        z-index: 100;
        overflow: hidden;
        background-color: var(--bg-color);
        padding-top: env(safe-area-inset-top);
        padding-bottom: env(safe-area-inset-bottom);
        padding-left: env(safe-area-inset-left);
        padding-right: env(safe-area-inset-right);
        box-sizing: border-box;
    }

    #btn-back-sidebar {
        display: block !important;
    }

    /* Header: normal flex child, stays at top because the messages list (not the
       header) is the scrollable element. No position:fixed needed here. */
    .chat-header {
        padding: 10px;
        flex-shrink: 0;
        position: relative;
        z-index: 2;
        height: auto;
        min-height: 60px;
        background-color: var(--bg-panel);
    }

    .chat-header-info img {
        width: 35px;
        height: 35px;
    }

    .chat-header-text h2 {
        font-size: 16px;
    }

    /* Only the messages list scrolls — header (top) and input (bottom) are
       regular flex items above/below it, so they never move. */
    .chat-messages {
        flex: 1 1 auto;
        min-height: 0;
        overflow-y: auto;
        -webkit-overflow-scrolling: touch;
    }

    .message {
        max-width: 85%;
    }

    /* Modal Adjustments */
    .modal-content {
        width: 90%;
        padding: 20px;
    }

    #idle-modal .modal-content {
        padding: 20px;
    }

    /* Input bar: normal flex child at the bottom of .main-chat — not fixed,
       so it can't create a phantom overlay above the keyboard area. */
    .chat-input-area {
        flex-shrink: 0;
        width: 100%;
        padding: 10px 16px;
        padding-bottom: calc(10px + env(safe-area-inset-bottom));
        background-color: var(--bg-panel);
        position: relative;
        z-index: 2;
        box-shadow: 0 -2px 10px rgba(0, 0, 0, 0.3);
        box-sizing: border-box;
    }
}

.role-super-admin {
    background-color: #ff5252;
    color: white;
}

.role-admin {
    background-color: #ffab40;
    color: black;
}

.role-usuario {
    background-color: var(--primary);
    color: white;
}

.btn-login {
    background-color: var(--primary);
    color: #fff;
    border: none;
    padding: 15px;
    border-radius: 8px;
    font-size: 16px;
    font-weight: 600;
    cursor: pointer;
    transition: background-color 0.3s, transform 0.1s;
    display: flex;
    justify-content: center;
    align-items: center;
    gap: 10px;
}

.btn-login:hover {
    background-color: var(--primary-dark);
}

.btn-login:active {
    transform: scale(0.98);
}

/* --- Chat Screen --- */
.app-container {
    display: flex;
    width: 95%;
    max-width: 1700px;
    height: 92vh;
    background-color: var(--bg-panel);
    box-shadow: 0 20px 60px rgba(0, 0, 0, 0.6);
    border-radius: 16px;
    overflow: hidden;
    position: relative;
}

@media (max-width: 1400px) {
    .app-container {
        width: 98%;
        height: 96vh;
    }
}

@media (max-width: 1024px) {
    .app-container {
        width: 100%;
        height: 100vh;
        max-width: 100%;
        border-radius: 0;
    }
}

/* Sidebar */
.sidebar {
    width: 30%;
    min-width: 300px;
    max-width: 450px;
    border-right: 1px solid var(--border-color);
    display: flex;
    flex-direction: column;
    background-color: var(--bg-color);
}

.sidebar-footer {
    padding: 10px 15px;
    border-top: 1px solid var(--border-color);
    background: var(--bg-panel);
}

.app-version-top {
    position: absolute;
    top: 15px;
    left: 15px;
    font-size: 12px;
    color: var(--primary);
    font-weight: 600;
    z-index: 10;
}

    font-size: 12px;
    color: var(--primary);
    opacity: 1;
    font-weight: 600;
}


.sidebar-header {
    height: 60px;
    background-color: var(--bg-panel);
    padding: 10px 16px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    border-bottom: 1px solid var(--border-color);
}

.user-profile {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 4px 8px;
    border-radius: 8px;
    transition: background 0.2s;
}

.user-profile:hover {
    background: rgba(255,255,255,0.05);
}

.user-profile:hover .fa-pen {
    opacity: 1 !important;
}

.fa-pen {
    opacity: 0;
    transition: opacity 0.2s;
}

.user-profile img {
    width: 40px;
    height: 40px;
    border-radius: 50%;
    object-fit: cover;
    cursor: pointer;
}

.user-profile span {
    font-weight: 500;
    font-size: 15px;
}

.header-actions {
    display: flex;
    gap: 20px;
    color: var(--text-secondary);
}

.header-actions i {
    font-size: 20px;
    cursor: pointer;
    transition: color 0.3s;
}

.header-actions i:hover {
    color: var(--text-primary);
}

.search-bar {
    padding: 8px 12px;
    background-color: var(--bg-color);
    border-bottom: 1px solid var(--border-color);
}

.search-input {
    background-color: var(--bg-panel);
    border-radius: 8px;
    display: flex;
    align-items: center;
    padding: 0 15px;
    height: 35px;
}

.search-input i {
    color: var(--text-secondary);
    font-size: 14px;
    margin-right: 15px;
}

.search-input input {
    background: transparent;
    border: none;
    color: var(--text-primary);
    width: 100%;
    font-size: 14px;
    outline: none;
}

.contact-list {
    flex: 1;
    overflow-y: auto;
    background-color: var(--bg-color);
}

/* Scrollbar styling */
::-webkit-scrollbar {
    width: 6px;
}

::-webkit-scrollbar-track {
    background: transparent;
}

::-webkit-scrollbar-thumb {
    background: rgba(255, 255, 255, 0.16);
    border-radius: 10px;
}

.contact-item {
    position: relative;
    display: flex;
    align-items: center;
    padding: 10px 15px;
    cursor: pointer;
    transition: background 0.2s, transform 0.2s;
    border-bottom: 1px solid var(--border-color);
    will-change: transform, background;
}

.contact-item:active {
    transform: scale(0.98);
}

.online-indicator {
    position: absolute;
    bottom: 12px;
    left: 45px;
    width: 12px;
    height: 12px;
    background-color: #22c55e;
    border: 2px solid var(--bg-panel);
    border-radius: 50%;
    z-index: 5;
}

.status-dot {
    width: 8px;
    height: 8px;
    background-color: #22c55e;
    border-radius: 50%;
    display: inline-block;
    margin-right: 5px;
}

.contact-item:hover {
    background-color: var(--bg-panel);
}

.contact-item.active {
    background-color: var(--bg-panel);
}

.contact-item img {
    width: 49px;
    height: 49px;
    border-radius: 50%;
    margin-right: 15px;
}

.contact-info {
    flex: 1;
    display: flex;
    flex-direction: column;
    justify-content: center;
}

.contact-name-time {
    display: flex;
    justify-content: space-between;
    margin-bottom: 3px;
}

.contact-name {
    font-size: 17px;
    color: var(--text-primary);
}

.contact-time {
    font-size: 12px;
    color: var(--text-secondary);
}

.contact-message-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
}

.contact-status-row { margin: 1px 0 2px 0; }
.contact-status { font-size: 11px; display: block; }
.contact-status.online-text { color: #22c55e; font-weight: 500; }
.contact-status.offline-text { color: var(--text-secondary); }

.contact-message {
    font-size: 14px;
    color: var(--text-secondary);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    flex: 1;
    min-width: 0;
}

.unread-badge {
    background-color: #25d366;
    color: #fff;
    font-size: 11px;
    font-weight: 700;
    min-width: 20px;
    height: 20px;
    border-radius: 10px;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 0 5px;
    flex-shrink: 0;
    animation: badgePop 0.2s ease;
}

@keyframes badgePop {
    from { transform: scale(0.5); opacity: 0; }
    to   { transform: scale(1);   opacity: 1; }
}

/* Main Chat */
.main-chat {
    flex: 1;
    display: flex;
    flex-direction: column;
    background-color: #f5faff;
    position: relative;
}

/* Chat background pattern */
.main-chat::before {
    content: '';
    position: absolute;
    top: 0;
    left: 0;
    width: 100%;
    height: 100%;
    background-image: radial-gradient(#b3d9ff 0.5px, transparent 0.5px);
    background-size: 20px 20px;
    opacity: 0.3;
    z-index: 0;
}

/* --- Admin Modal --- */
.modal {
    display: none;
    position: fixed;
    top: 0;
    left: 0;
    width: 100%;
    height: 100%;
    background-color: rgba(0, 0, 0, 0.8);
    z-index: 1000;
    justify-content: center;
    align-items: center;
}

.modal.active {
    display: flex;
}

.modal-content {
    background-color: var(--bg-panel);
    width: 90%;
    max-width: 1000px;
    height: 80vh;
    border-radius: 12px;
    display: flex;
    flex-direction: column;
    overflow: hidden;
}

.modal-header {
    padding: 20px;
    background-color: var(--bg-color);
    border-bottom: 1px solid var(--border-color);
    display: flex;
    justify-content: space-between;
    align-items: center;
}

.modal-header i {
    cursor: pointer;
    font-size: 20px;
}

.modal-body {
    flex: 1;
    overflow-y: auto;
    padding: 20px;
}

.admin-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 20px;
}

@media (max-width: 768px) {
    .admin-grid {
        grid-template-columns: 1fr;
    }
}

.admin-card {
    background-color: var(--bg-color);
    padding: 20px;
    border-radius: 8px;
    border: 1px solid var(--border-color);
}

.admin-card h3 {
    margin-bottom: 20px;
    font-size: 18px;
    color: var(--primary);
}

#admin-create-user-form {
    display: flex;
    flex-direction: column;
    gap: 15px;
}

#admin-create-user-form input,
#admin-create-user-form select {
    background-color: var(--bg-panel);
    border: 1px solid var(--border-color);
    color: var(--text-primary);
    padding: 10px;
    border-radius: 6px;
    outline: none;
}

.admin-user-list {
    display: flex;
    flex-direction: column;
    gap: 10px;
}

.admin-user-item {
    display: flex;
    justify-content: space-between;
    align-items: center;
    background-color: var(--bg-panel);
    padding: 10px 14px;
    border-radius: 6px;
    transition: opacity 0.3s;
}

.admin-user-item i {
    cursor: pointer;
    font-size: 16px;
}

.user-actions {
    display: flex;
    align-items: center;
    gap: 16px;
}

.chat-header {
    height: 60px;
    background-color: var(--bg-panel);
    padding: 10px 16px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    z-index: 1;
    border-bottom: 1px solid var(--border-color);
}

.chat-header-info {
    display: flex;
    align-items: center;
    gap: 15px;
}

.chat-header-info img {
    width: 40px;
    height: 40px;
    border-radius: 50%;
    opacity: 0.5;
    transition: opacity 0.3s;
}

.chat-header-info.active img {
    opacity: 1;
}

.chat-header-text h2 {
    font-size: 16px;
    font-weight: 400;
}

.chat-header-text .status {
    font-size: 13px;
    color: var(--text-secondary);
    display: flex;
    align-items: center;
    gap: 4px;
}

.status.online {
    color: #22c55e;
    font-weight: 500;
}

.chat-header-actions {
    display: flex;
    gap: 20px;
    color: #aebac1;
    font-size: 20px;
}

.chat-header-actions i {
    cursor: pointer;
}

.chat-messages {
    flex: 1;
    padding: 20px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 10px;
    z-index: 1;
}

.welcome-message {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    height: 100%;
    color: var(--text-secondary);
    text-align: center;
}

.welcome-message i {
    font-size: 100px;
    color: #374248;
    margin-bottom: 20px;
}

.welcome-message h2 {
    font-size: 32px;
    font-weight: 300;
    color: var(--text-primary);
    margin-bottom: 15px;
}

.welcome-message p {
    font-size: 14px;
    max-width: 400px;
    line-height: 1.5;
}

.message {
    max-width: 65%;
    padding: 6px 7px 8px 9px;
    border-radius: 7px;
    font-size: 14.2px;
    line-height: 19px;
    color: var(--text-primary);
    position: relative;
    box-shadow: 0 1px 2px rgba(66, 165, 245, 0.15);
    animation: slideUp 0.3s ease;
}

.message.sent { color: #ffffff; }
.message.received { color: var(--text-primary); }

.message .time {
    font-size: 11px;
    color: rgba(255, 255, 255, 0.7);
    float: right;
    margin-top: 10px;
    margin-left: 10px;
}

.message.received .time {
    color: var(--text-secondary);
}

.message.received {
    align-self: flex-start;
    background-color: var(--msg-in);
    border-top-left-radius: 0;
    border: 1px solid var(--border-color);
}

.message.received::before {
    content: '';
    position: absolute;
    top: 0;
    left: -8px;
    width: 0;
    height: 0;
    border-top: 8px solid var(--msg-in);
    border-left: 8px solid transparent;
}

.message.sent {
    align-self: flex-end;
    background-color: var(--msg-out);
    border-top-right-radius: 0;
}

.message.sent::before {
    content: '';
    position: absolute;
    top: 0;
    right: -8px;
    width: 0;
    height: 0;
    border-top: 8px solid var(--msg-out);
    border-right: 8px solid transparent;
}

/* Opciones de mensaje y edición */
.message-options-btn {
    position: absolute;
    top: 2px;
    right: 5px;
    color: rgba(255, 255, 255, 0.5);
    font-size: 12px;
    cursor: pointer;
    opacity: 0;
    transition: opacity 0.2s;
    padding: 2px;
}

.message:hover .message-options-btn {
    opacity: 1;
}

.options-menu {
    position: absolute;
    top: 20px;
    right: 5px;
    background-color: var(--bg-panel);
    border: 1px solid var(--border-color);
    border-radius: 6px;
    box-shadow: 0 4px 12px rgba(66, 165, 245, 0.2);
    display: none;
    flex-direction: column;
    z-index: 10;
    min-width: 120px;
    overflow: hidden;
}

.options-menu.active {
    display: flex;
}

.options-menu-item {
    padding: 8px 12px;
    font-size: 13px;
    color: var(--text-primary);
    cursor: pointer;
    transition: background 0.2s;
    display: flex;
    align-items: center;
    gap: 8px;
}

.options-menu-item:hover {
    background-color: var(--bg-hover);
}

.options-menu-item.danger {
    color: #f43f5e;
}

.edited-tag {
    font-size: 10px;
    color: rgba(255,255,255,0.5);
    font-style: italic;
    margin-left: 5px;
}

.deleted-msg {
    font-style: italic;
    color: rgba(255,255,255,0.6);
    display: flex;
    align-items: center;
    gap: 5px;
}

.reply-preview {
    background-color: rgba(30, 100, 180, 0.15);
    border-left: 4px solid var(--primary);
    padding: 6px 10px;
    border-radius: 4px;
    margin-bottom: 5px;
    font-size: 13px;
}

.reply-preview .reply-sender {
    color: var(--primary);
    font-weight: 600;
    margin-bottom: 2px;
    display: block;
}

.reply-preview .reply-text {
    color: var(--text-secondary);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
}

.reply-box-input {
    position: absolute;
    bottom: 100%;
    left: 0;
    width: 100%;
    background-color: var(--bg-panel);
    padding: 10px 16px;
    display: none;
    align-items: center;
    justify-content: space-between;
    border-top: 1px solid var(--border-color);
    z-index: 0;
}

.reply-box-input.active {
    display: flex;
}

.reply-box-content {
    background-color: var(--bg-color);
    border-left: 4px solid var(--primary);
    padding: 8px 12px;
    border-radius: 4px;
    flex: 1;
    margin-right: 15px;
}

.close-reply {
    color: var(--text-secondary);
    cursor: pointer;
    font-size: 18px;
    padding: 5px;
}

.close-reply:hover {
    color: var(--text-primary);
}

.chat-input-area {
    min-height: 62px;
    background-color: var(--bg-panel);
    padding: 10px 16px;
    display: flex;
    align-items: center;
    gap: 15px;
    z-index: 1;
}

.chat-input-area i {
    color: #aebac1;
    font-size: 24px;
    cursor: pointer;
    transition: color 0.3s;
}

.chat-input-area i:hover {
    color: var(--text-primary);
}

#send-btn {
    color: var(--primary) !important;
    font-size: 26px !important;
    padding: 4px;
    display: none; /* Controlled by JS */
    align-items: center;
    justify-content: center;
}

#send-btn:active {
    transform: scale(0.9);
}

/* Botón de micrófono */
.voice-btn {
    width: 40px;
    height: 40px;
    border-radius: 50%;
    background: transparent;
    display: flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    transition: background 0.2s, transform 0.1s;
    flex-shrink: 0;
    user-select: none;
    -webkit-user-select: none;
}

.voice-btn i {
    color: #aebac1;
    font-size: 22px;
    pointer-events: none;
}

.voice-btn:hover {
    background: rgba(255,255,255,0.08);
}

.voice-btn:hover i {
    color: var(--text-primary);
}

.voice-btn.recording {
    background: #f43f5e;
    animation: pulse-red 1s infinite;
}

.voice-btn.recording i {
    color: #fff;
}

@keyframes pulse-red {
    0%, 100% { box-shadow: 0 0 0 0 rgba(244,63,94,0.5); }
    50%       { box-shadow: 0 0 0 10px rgba(244,63,94,0); }
}

/* Barra de grabación */
.recording-bar {
    height: 62px;
    background-color: var(--bg-panel);
    padding: 0 16px;
    display: flex;
    align-items: center;
    gap: 12px;
    border-top: 1px solid var(--border-color);
}

.recording-dot {
    width: 10px;
    height: 10px;
    border-radius: 50%;
    background: #f43f5e;
    animation: blink 1s infinite;
    flex-shrink: 0;
}

@keyframes blink {
    0%, 100% { opacity: 1; }
    50%       { opacity: 0.2; }
}

#recording-timer {
    font-size: 15px;
    font-weight: 600;
    color: #f43f5e;
    min-width: 36px;
}

.rec-btn {
    border: none;
    background: transparent;
    cursor: pointer;
    padding: 6px 8px;
    border-radius: 50%;
    display: flex;
    align-items: center;
    justify-content: center;
    transition: background 0.2s;
}

.rec-btn-cancel { color: #aebac1; font-size: 18px; }
.rec-btn-cancel:hover { background: rgba(244,63,94,0.15); color: #f43f5e; }

.rec-btn-send { color: var(--primary); font-size: 20px; }
.rec-btn-send:hover { background: rgba(99,102,241,0.15); }

/* Bubble de mensaje de audio */
.audio-message {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 4px 0;
}

.audio-icon {
    color: var(--primary);
    font-size: 18px;
    flex-shrink: 0;
}

.audio-message audio {
    border-radius: 20px;
    outline: none;
    accent-color: var(--primary);
}

.input-container {
    flex: 1;
    background-color: var(--input-bg);
    border-radius: 8px;
    padding: 9px 12px;
}

.input-container input {
    width: 100%;
    background: transparent;
    border: none;
    color: var(--text-primary);
    font-size: 15px;
    outline: none;
}

/* v3.4.11: el campo de mensaje es un textarea que crece (Mayús+Enter = nueva línea) */
.input-container textarea {
    display: block;
    width: 100%;
    background: transparent;
    border: none;
    color: var(--text-primary);
    font-family: inherit;
    font-size: 15px;
    line-height: 20px;
    height: 20px;
    max-height: 120px;
    resize: none;
    overflow-y: hidden;
    outline: none;
    padding: 0;
    margin: 0;
}

/* --- Voice Recording UI --- */
.chat-input-area.recording-mode>i,
.chat-input-area.recording-mode>.input-container {
    display: none !important;
}

#voice-recording-overlay {
    display: none;
    align-items: center;
    justify-content: space-between;
    width: 100%;
    gap: 15px;
    animation: fadeIn 0.3s ease;
}

.voice-rec-btn {
    width: 42px;
    height: 42px;
    border-radius: 50%;
    border: none;
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 18px;
    transition: all 0.2s ease;
    flex-shrink: 0;
}

.voice-rec-btn.cancel {
    background-color: #f43f5e;
    color: white;
}

.voice-rec-btn.cancel:hover {
    background-color: #e11d48;
    transform: scale(1.1);
}

.voice-rec-btn.send {
    background-color: var(--primary);
    color: white;
}

.voice-rec-btn.send:hover {
    background-color: var(--primary-dark);
    transform: scale(1.1);
}

.voice-rec-info {
    flex: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 12px;
    background: var(--input-bg);
    border-radius: 8px;
    padding: 10px 16px;
}

.voice-rec-dot {
    width: 12px;
    height: 12px;
    background-color: #f43f5e;
    border-radius: 50%;
    animation: voicePulse 1s infinite;
}

@keyframes voicePulse {

    0%,
    100% {
        opacity: 1;
        transform: scale(1);
    }

    50% {
        opacity: 0.4;
        transform: scale(0.8);
    }
}

#voice-rec-timer {
    font-size: 16px;
    font-weight: 500;
    color: var(--text-primary);
    font-variant-numeric: tabular-nums;
}

/* Voice Message Bubble */
.voice-message-bubble {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 200px;
}

.voice-message-bubble i {
    color: rgba(255, 255, 255, 0.7);
    font-size: 16px;
    flex-shrink: 0;
}

.voice-message-bubble audio {
    width: 100%;
    height: 36px;
    border-radius: 18px;
}

/* Tint audio controls for dark theme */
.voice-message-bubble audio::-webkit-media-controls-panel {
    background: rgba(255, 255, 255, 0.1);
    border-radius: 18px;
}

/* --- SEK-Time Call Modal --- */
.call-modal-content {
    max-width: 1200px;
    height: 90vh;
    border-radius: 20px;
    background-color: #f5faff;
    display: flex;
    flex-direction: column;
}

.call-modal-header {
    background-color: #ffffff;
    border: none;
    padding: 15px 25px;
    display: flex;
    justify-content: space-between;
    align-items: center;
}

.call-info {
    display: flex;
    align-items: center;
    gap: 15px;
    color: white;
}

.call-info i {
    color: var(--primary);
    font-size: 20px;
}

#jitsi-container {
    flex: 1;
    width: 100%;
    height: 100%;
}

.btn-danger-circle {
    width: 50px;
    height: 50px;
    background-color: #f43f5e;
    border: none;
    border-radius: 50%;
    color: white;
    font-size: 20px;
    cursor: pointer;
    display: flex;
    justify-content: center;
    align-items: center;
    transition: transform 0.2s, background-color 0.2s;
}

.btn-danger-circle:hover {
    background-color: #e11d48;
    transform: scale(1.1);
}

.chat-header-actions i#btn-video-call:hover,
.chat-header-actions i#btn-voice-call:hover {
    color: var(--primary);
}

/* Spinner for Jitsi loading */
#jitsi-loader {
    position: absolute;
    top: 50%;
    left: 50%;
    transform: translate(-50%, -50%);
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 15px;
    color: var(--text-secondary);
    z-index: 10;
    transition: opacity 0.3s;
}

#jitsi-loader.jitsi-hidden {
    display: none;
    opacity: 0;
}

.spinner {
    width: 40px;
    height: 40px;
    border: 4px solid rgba(255, 255, 255, 0.1);
    border-left-color: var(--primary);
    border-radius: 50%;
    animation: spin 1s linear infinite;
}

@keyframes spin {
    to {
        transform: rotate(360deg);
    }
}

/* --- Ringing / Incoming Call Overlay --- */
.calling-overlay {
    position: fixed;
    top: 0;
    left: 0;
    width: 100%;
    height: 100%;
    background-color: rgba(15, 23, 42, 0.95);
    z-index: 3000;
    display: none;
    justify-content: center;
    align-items: center;
    backdrop-filter: blur(10px);
}

.calling-overlay.active {
    display: flex;
    animation: fadeIn 0.4s;
}

.calling-container {
    text-align: center;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 30px;
}

.caller-avatar {
    width: 150px;
    height: 150px;
    border-radius: 50%;
    border: 5px solid var(--primary);
    box-shadow: 0 0 30px rgba(99, 102, 241, 0.4);
    animation: pulse 2s infinite;
}

@keyframes pulse {
    0% {
        transform: scale(1);
        box-shadow: 0 0 0 0 rgba(99, 102, 241, 0.4);
    }

    70% {
        transform: scale(1.05);
        box-shadow: 0 0 0 20px rgba(99, 102, 241, 0);
    }

    100% {
        transform: scale(1);
        box-shadow: 0 0 0 0 rgba(99, 102, 241, 0);
    }
}

.calling-text h2 {
    font-size: 32px;
    margin-bottom: 10px;
    color: white;
}

.calling-text p {
    color: var(--text-secondary);
    font-size: 18px;
    letter-spacing: 1px;
}

.calling-actions {
    display: flex;
    gap: 40px;
}

.btn-call-action {
    width: 70px;
    height: 70px;
    border-radius: 50%;
    border: none;
    display: flex;
    justify-content: center;
    align-items: center;
    font-size: 24px;
    color: white;
    cursor: pointer;
    transition: all 0.3s;
}

.btn-call-action.accept {
    background-color: #22c55e;
}

.btn-call-action.accept:hover {
    background-color: #16a34a;
    transform: scale(1.1) rotate(15deg);
}

.btn-call-action.decline {
    background-color: #f43f5e;
}

.btn-call-action.decline:hover {
    background-color: #e11d48;
    transform: scale(1.1) rotate(-15deg);
}

/* --- Version Label --- */
.app-version {
    position: absolute;
    top: 10px;
    right: 170px;
    font-size: 11px;
    color: var(--text-secondary);
    background: rgba(0, 0, 0, 0.3);
    padding: 4px 10px;
    border-radius: 20px;
    pointer-events: none;
    z-index: 100;
    letter-spacing: 0.5px;
    backdrop-filter: blur(4px);
}

/* --- Inactivity Modal --- */
#idle-modal .modal-content {
    max-width: 400px;
    height: auto;
    padding: 40px;
    text-align: center;
    gap: 20px;
    border: 2px solid var(--primary);
    box-shadow: 0 0 50px rgba(99, 102, 241, 0.4);
    display: flex;
    flex-direction: column;
    align-items: center;
}

#idle-modal i {
    font-size: 60px;
    color: var(--primary);
    margin-bottom: 5px;
}

#idle-modal h2 {
    font-size: 26px;
    color: white;
    font-weight: 600;
}

#idle-modal p {
    color: var(--text-secondary);
    font-size: 16px;
    line-height: 1.5;
}

#idle-timer-display {
    display: block;
    margin: 15px 0;
    font-weight: 700;
    color: var(--primary);
    font-size: 32px;
    letter-spacing: 2px;
    font-family: monospace;
}

.btn-idle-confirm {
    width: 100%;
}

/* --- Group Modal --- */
.member-selection-list {
    max-height: 300px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 10px;
    margin-top: 15px;
    padding: 10px;
    background: var(--bg-color);
    border-radius: 8px;
}

.member-item {
    display: flex;
    align-items: center;
    gap: 15px;
    padding: 10px;
    background: var(--bg-panel);
    border-radius: 8px;
    cursor: pointer;
    transition: background 0.2s;
}

.member-item:hover {
    background: var(--bg-hover);
}

.member-item input[type="checkbox"] {
    width: 18px;
    height: 18px;
    cursor: pointer;
}

.member-item label {
    flex: 1;
    cursor: pointer;
    font-size: 15px;
}

.group-badge {
    background-color: var(--primary);
    color: white;
    font-size: 10px;
    padding: 2px 6px;
    border-radius: 4px;
    margin-left: 8px;
    text-transform: uppercase;
}

/* --- Pinned Chats --- */
.btn-pin {
    color: var(--text-secondary);
    font-size: 12px;
    margin-left: 10px;
    cursor: pointer;
    transition: all 0.2s;
    opacity: 0.3;
}

.contact-item:hover .btn-pin {
    opacity: 1;
}

.btn-pin.active {
    color: #a855f7;
    /* Violet */
    opacity: 1;
    transform: rotate(-45deg);
}

.contact-item.pinned {
    border-left: 4px solid #a855f7;
    background-color: rgba(168, 85, 247, 0.05);
}

.contact-name-time {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 3px;
}

/* --- Dial Pad (Marcador) --- */
.dialpad-content {
    max-width: 320px !important;
    text-align: center;
}

.dialpad-display {
    background: rgba(255, 255, 255, 0.05);
    border-radius: 12px;
    padding: 20px;
    margin: 20px 0;
    display: flex;
    justify-content: space-between;
    align-items: center;
    height: 60px;
    border: 1px solid rgba(255, 255, 255, 0.1);
}

#dialpad-number {
    font-size: 32px;
    font-weight: 600;
    letter-spacing: 2px;
    color: var(--primary);
    flex: 1;
}

#btn-dialpad-delete {
    font-size: 20px;
    color: var(--text-secondary);
    cursor: pointer;
    padding: 10px;
}

.dialpad-grid {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 15px;
    margin-bottom: 25px;
}

.dial-btn {
    width: 65px;
    height: 65px;
    border-radius: 50%;
    background: rgba(255, 255, 255, 0.05);
    display: flex;
    justify-content: center;
    align-items: center;
    font-size: 24px;
    font-weight: 500;
    cursor: pointer;
    transition: all 0.2s;
    user-select: none;
    margin: 0 auto;
}

.dial-btn:hover {
    background: rgba(255, 255, 255, 0.15);
    transform: scale(1.05);
}

.dial-btn:active {
    transform: scale(0.95);
    background: var(--primary);
    color: white;
}

.dial-btn-empty {
    background: transparent;
    cursor: default;
}

.dial-btn-empty:hover {
    background: transparent;
    transform: none;
}

.btn-dial-call {
    width: 100%;
    padding: 15px;
    border-radius: 30px;
    background: #25d366;
    /* WhatsApp Green */
    color: white;
    border: none;
    font-size: 18px;
    font-weight: 600;
    cursor: pointer;
    display: flex;
    justify-content: center;
    align-items: center;
    gap: 10px;
    transition: all 0.3s;
}

.btn-dial-call:hover {
    background: #128c7e;
    box-shadow: 0 4px 15px rgba(37, 211, 102, 0.4);
}


.dial-error {
    color: #ef4444;
    font-size: 14px;
    margin-top: 15px;
    height: 20px;
}

.contact-phone {
    font-size: 11px;
    color: var(--text-secondary);
    opacity: 0.6;
    display: block;
    margin-top: 2px;
}

/* Mobile adjustments for dialpad */
@media (max-width: 768px) {
    .dialpad-content {
        width: 85% !important;
        padding: 25px !important;
    }

    .dial-btn {
        width: 60px;
        height: 60px;
    }
}

/* --- Directory Modal --- */
.directory-list {
    display: flex;
    flex-direction: column;
    gap: 12px;
    margin-top: 20px;
    padding-right: 5px;
}

.directory-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 15px;
    background: var(--bg-color);
    border-radius: 12px;
    border: 1px solid var(--border-color);
    transition: all 0.2s ease;
}

.directory-item:hover {
    background: var(--bg-hover);
    transform: translateY(-2px);
    box-shadow: 0 4px 12px rgba(0, 0, 0, 0.2);
}

.directory-item-info {
    display: flex;
    align-items: center;
    gap: 15px;
}

.directory-item img {
    width: 45px;
    height: 45px;
    border-radius: 50%;
}

.directory-item-text h4 {
    font-size: 16px;
    margin-bottom: 2px;
}

.directory-item-text span {
    font-size: 13px;
    color: var(--primary);
    font-weight: 600;
}

.btn-directory-action {
    background: var(--bg-panel);
    color: var(--text-primary);
    border: 1px solid var(--border-color);
    padding: 8px 15px;
    border-radius: 20px;
    font-size: 13px;
    cursor: pointer;
    transition: all 0.2s;
    display: flex;
    align-items: center;
    gap: 8px;
}

.btn-directory-action:hover {
    background: var(--primary);
    border-color: var(--primary);
    color: white;
}

/* --- WhatsApp Features (v2.17) --- */
.emoji-picker {
    position: absolute;
    bottom: 80px;
    left: 20px;
    background: var(--bg-panel);
    border: 1px solid var(--border-color);
    border-radius: 12px;
    padding: 10px;
    display: grid;
    grid-template-columns: repeat(6, 1fr);
    gap: 8px;
    box-shadow: 0 5px 20px rgba(0, 0, 0, 0.3);
    z-index: 1000;
    width: 250px;
    max-height: 200px;
    overflow-y: auto;
}

.emoji-item {
    font-size: 20px;
    cursor: pointer;
    text-align: center;
    padding: 5px;
    border-radius: 6px;
    transition: background 0.2s;
}

.emoji-item:hover {
    background: var(--bg-hover);
}

#chat-input-area {
    position: relative;
}

/* ══════════════════════════════════════════════════════════════════════
   NUEVAS FUNCIONES v3.4.9
   ══════════════════════════════════════════════════════════════════════ */

/* --- 1. Indicador de escritura --- */
.typing-inline {
    color: var(--primary);
    font-style: italic;
}

.typing-dots {
    display: inline-flex;
    gap: 2px;
    margin-left: 3px;
    vertical-align: middle;
}

.typing-dots span {
    width: 4px;
    height: 4px;
    border-radius: 50%;
    background-color: var(--primary);
    animation: typingBounce 1.2s infinite ease-in-out;
}

.typing-dots span:nth-child(2) { animation-delay: 0.15s; }
.typing-dots span:nth-child(3) { animation-delay: 0.3s; }

@keyframes typingBounce {
    0%, 60%, 100% { transform: translateY(0); opacity: 0.5; }
    30% { transform: translateY(-3px); opacity: 1; }
}

/* --- 2. Ticks de lectura --- */
.msg-ticks {
    font-size: 11px;
    margin-left: 4px;
    letter-spacing: -2px;
    display: inline-block;
    color: rgba(255, 255, 255, 0.75);
}

.msg-ticks.read {
    color: #34c7ff;
}

/* --- 3. Reacciones --- */
.message.has-reactions {
    margin-bottom: 14px;
}

.message-reactions {
    position: absolute;
    bottom: -13px;
    display: flex;
    gap: 3px;
    background: var(--bg-panel);
    border: 1px solid var(--border-color);
    border-radius: 12px;
    padding: 1px 6px;
    box-shadow: 0 1px 3px rgba(0, 0, 0, 0.18);
    font-size: 12px;
    line-height: 18px;
    z-index: 3;
    color: var(--text-primary);
}

.message.sent .message-reactions { right: 8px; }
.message.received .message-reactions { left: 8px; }

.message-reactions .reaction-count {
    font-size: 11px;
    color: var(--text-secondary);
}

.message-reactions .mine {
    font-weight: 700;
}

.reaction-picker {
    position: absolute;
    bottom: 100%;
    margin-bottom: 6px;
    background: var(--bg-panel);
    border: 1px solid var(--border-color);
    border-radius: 24px;
    padding: 6px 10px;
    display: flex;
    gap: 8px;
    box-shadow: 0 4px 16px rgba(0, 0, 0, 0.25);
    z-index: 60;
    animation: fadeIn 0.15s ease;
}

.message.sent .reaction-picker { right: 0; }
.message.received .reaction-picker { left: 0; }

.reaction-picker span {
    font-size: 21px;
    cursor: pointer;
    transition: transform 0.15s;
    line-height: 1;
    user-select: none;
}

.reaction-picker span:hover { transform: scale(1.3); }
.reaction-picker span.selected { transform: scale(1.25); filter: drop-shadow(0 0 3px var(--primary)); }

.message { -webkit-touch-callout: none; }

/* --- 4. Foto de perfil --- */
.avatar-preview-large {
    width: 96px;
    height: 96px;
    border-radius: 50%;
    object-fit: cover;
    display: block;
    margin: 0 auto 12px auto;
    border: 3px solid var(--primary);
}

.avatar-actions {
    display: flex;
    gap: 8px;
    justify-content: center;
    margin-bottom: 16px;
}

.avatar-actions button {
    background: var(--input-bg);
    color: var(--text-primary);
    border: 1px solid var(--border-color);
    border-radius: 8px;
    padding: 7px 12px;
    font-size: 13px;
    cursor: pointer;
}

.avatar-actions button:hover { background: var(--bg-hover); }
.avatar-actions button:disabled { opacity: 0.5; cursor: wait; }

#my-profile-img,
.contact-item img,
#active-contact-img {
    object-fit: cover;
}

/* --- 5. Editado visible en mensajes recibidos --- */
.message.received .edited-tag {
    color: var(--text-secondary);
}

/* --- 6. Buscar dentro de un chat --- */
.chat-search-bar {
    display: none;
    align-items: center;
    gap: 8px;
    padding: 8px 14px;
    background: var(--bg-panel);
    border-bottom: 1px solid var(--border-color);
}

.chat-search-bar.active { display: flex; }

.chat-search-bar input {
    flex: 1;
    min-width: 0;
    border: 1px solid var(--border-color);
    background: var(--input-bg);
    color: var(--text-primary);
    padding: 8px 12px;
    border-radius: 8px;
    font-size: 14px;
    outline: none;
}

.chat-search-bar input:focus { border-color: var(--primary); }

.chat-search-bar i {
    cursor: pointer;
    color: var(--text-secondary);
    padding: 7px;
    border-radius: 6px;
}

.chat-search-bar i:hover {
    background: var(--bg-hover);
    color: var(--primary);
}

.chat-search-count {
    font-size: 12px;
    color: var(--text-secondary);
    white-space: nowrap;
    min-width: 44px;
    text-align: center;
}

.message.search-match {
    outline: 2px solid var(--primary);
    outline-offset: 2px;
}

.message.search-match-current {
    outline: 2px solid #f59e0b;
    box-shadow: 0 0 0 4px rgba(245, 158, 11, 0.25);
}

#btn-chat-search { cursor: pointer; }

/* --- 7. Modo oscuro --- */
[data-theme="dark"] {
    --bg-color: #0b1220;
    --bg-panel: #111827;
    --bg-hover: #1f2937;
    --primary: #3b9eff;
    --primary-dark: #2563eb;
    --text-primary: #e5e7eb;
    --text-secondary: #94a3b8;
    --border-color: #243044;
    --msg-in: #1e293b;
    --msg-out: #2563eb;
    --msg-text: #ffffff;
    --input-bg: #1a2332;
    --app-bg: #060a13;
}

[data-theme="dark"] #login-screen {
    background: linear-gradient(135deg, #060a13 0%, #0b1220 100%);
}

[data-theme="dark"] .reply-preview {
    background-color: rgba(59, 158, 255, 0.15);
}

.header-actions { position: relative; }

.header-actions .theme-toggle-btn,
.header-actions .sound-btn {
    cursor: pointer;
}

/* --- 8. Sonidos de notificación --- */
.sound-settings-menu {
    position: absolute;
    top: 36px;
    right: 0;
    background: var(--bg-panel);
    border: 1px solid var(--border-color);
    border-radius: 10px;
    box-shadow: 0 6px 20px rgba(0, 0, 0, 0.3);
    padding: 10px;
    display: none;
    flex-direction: column;
    gap: 4px;
    z-index: 200;
    min-width: 210px;
    color: var(--text-primary);
}

.sound-settings-menu.active { display: flex; }

.sound-settings-menu .sound-title {
    font-size: 12px;
    font-weight: 600;
    color: var(--text-secondary);
    padding: 2px 6px 4px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
}

.sound-settings-menu label {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 13px;
    cursor: pointer;
    padding: 5px 6px;
    border-radius: 6px;
}

.sound-settings-menu label:hover { background: var(--bg-hover); }

.sound-settings-menu input[type="range"] {
    width: 100%;
    accent-color: var(--primary);
}

.sound-settings-menu hr {
    border: none;
    border-top: 1px solid var(--border-color);
    margin: 4px 0;
}

/* --- Notas de voz bajo demanda (v3.4.10) --- */
.voice-play-btn {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    background: rgba(255, 255, 255, 0.18);
    color: inherit;
    border: 1px solid rgba(255, 255, 255, 0.35);
    border-radius: 18px;
    padding: 8px 14px;
    font-size: 13.5px;
    cursor: pointer;
}

.message.received .voice-play-btn {
    background: var(--input-bg);
    border-color: var(--border-color);
    color: var(--text-primary);
}

.voice-play-btn.playing { box-shadow: 0 0 0 2px var(--primary); }
.voice-play-btn:disabled { opacity: 0.7; cursor: wait; }


/* --- Ojo para ver la contraseña en el login (v3.4.11) --- */
.input-group.has-toggle input {
    padding-right: 48px;
}

.input-group .password-toggle {
    position: absolute;
    right: 6px;
    background: none;
    border: none;
    cursor: pointer;
    padding: 9px 10px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--text-secondary);
    border-radius: 8px;
}

.input-group .password-toggle svg {
    display: block;
    width: 20px;
    height: 20px;
}

.input-group .password-toggle svg[hidden] {
    display: none;
}

.input-group .password-toggle:hover,
.input-group .password-toggle:focus-visible {
    color: var(--primary);
}

/* Edge dibuja su propio ojo en los campos de contraseña: se oculta para no duplicarlo */
input[type="password"]::-ms-reveal,
input[type="password"]::-ms-clear {
    display: none;
}

/* =========================================================
   v3.4.13 - Toques de vida (sin cambiar la paleta de colores)
   ========================================================= */

/* Icono de cerrar sesion (imagen propia) */
.header-actions .logout-icon {
    width: 30px;
    height: 30px;
    border-radius: 50%;
    cursor: pointer;
    flex-shrink: 0;
    align-self: center;
    box-shadow: 0 2px 6px rgba(66, 165, 245, 0.35);
    transition: transform 0.25s cubic-bezier(.34, 1.56, .64, 1), box-shadow 0.25s;
}
.header-actions .logout-icon:hover {
    transform: scale(1.15) rotate(-8deg);
    box-shadow: 0 4px 12px rgba(66, 165, 245, 0.55);
}
.header-actions .logout-icon:active { transform: scale(0.92); }
.header-actions .logout-icon:focus-visible { outline: 2px solid var(--primary); outline-offset: 2px; }

/* Iconos de la cabecera: rebotan y se tiñen de azul */
.header-actions i,
.chat-header-actions i,
.chat-input-area i {
    transition: color 0.2s, transform 0.2s cubic-bezier(.34, 1.56, .64, 1);
}
.header-actions i:hover,
.chat-header-actions i:hover {
    color: var(--primary);
    transform: translateY(-2px) scale(1.15);
}
.chat-input-area i:hover { transform: scale(1.15); }

/* Login: logo flotando y campos que se iluminan */
.logo-container svg { animation: logoFloat 4s ease-in-out infinite; }
@keyframes logoFloat {
    0%, 100% { transform: translateY(0); }
    50%      { transform: translateY(-7px); }
}
.login-container { border-top: 4px solid var(--primary); }
.input-group input { transition: border-color 0.2s, box-shadow 0.25s; }
.input-group input:focus { box-shadow: 0 0 0 4px rgba(66, 165, 245, 0.22); }
.btn-login { box-shadow: 0 4px 12px rgba(66, 165, 245, 0.35); transition: background-color 0.3s, transform 0.15s, box-shadow 0.25s; }
.btn-login:hover { transform: translateY(-2px); box-shadow: 0 8px 18px rgba(66, 165, 245, 0.45); }
.btn-login:active { transform: scale(0.98); box-shadow: 0 2px 6px rgba(66, 165, 245, 0.3); }

/* Cabeceras con una linea de color suave */
.sidebar-header,
.chat-header {
    border-bottom: none;
    box-shadow: 0 2px 0 0 var(--primary), 0 6px 14px rgba(66, 165, 245, 0.12);
}

/* Contactos: se deslizan al pasar el raton y la foto tiene aro */
.contact-item { transition: background 0.2s, transform 0.2s, box-shadow 0.2s; }
.contact-item:hover { transform: translateX(4px); box-shadow: inset 4px 0 0 var(--primary); }
.contact-item img { border: 2px solid transparent; transition: border-color 0.25s, transform 0.25s; }
.contact-item:hover img { border-color: var(--primary); transform: scale(1.06); }
.contact-item.active { box-shadow: inset 4px 0 0 var(--primary); }

/* "En linea": el puntito late */
.online-indicator { animation: onlinePulse 2s ease-out infinite; }
@keyframes onlinePulse {
    0%   { box-shadow: 0 0 0 0 rgba(34, 197, 94, 0.55); }
    70%  { box-shadow: 0 0 0 7px rgba(34, 197, 94, 0); }
    100% { box-shadow: 0 0 0 0 rgba(34, 197, 94, 0); }
}
.status-dot { animation: onlinePulse 2s ease-out infinite; }

/* Contador de no leidos con latido */
.unread-badge { animation: badgePop 0.2s ease, badgeBeat 2.4s ease-in-out 0.4s infinite; }
@keyframes badgeBeat {
    0%, 100% { transform: scale(1); }
    50%      { transform: scale(1.15); }
}

/* Mensajes: aparecen con un "pop" desde su lado y tienen mas cuerpo */
.message { border-radius: 12px; box-shadow: 0 2px 6px rgba(66, 165, 245, 0.18); }
.message.received { border-top-left-radius: 0; animation: msgPopLeft 0.28s cubic-bezier(.34, 1.56, .64, 1); transform-origin: top left; }
.message.sent     { border-top-right-radius: 0; animation: msgPopRight 0.28s cubic-bezier(.34, 1.56, .64, 1); transform-origin: top right; }
@keyframes msgPopLeft  { from { opacity: 0; transform: translateX(-14px) scale(0.9); } to { opacity: 1; transform: none; } }
@keyframes msgPopRight { from { opacity: 0; transform: translateX(14px) scale(0.9); }  to { opacity: 1; transform: none; } }

/* Zona de escribir: el campo se ilumina y el avion de enviar salta */
.input-container { transition: box-shadow 0.25s; }
.input-container:focus-within { box-shadow: 0 0 0 3px rgba(66, 165, 245, 0.25); }
#send-btn { transition: transform 0.2s cubic-bezier(.34, 1.56, .64, 1); }
#send-btn:hover { transform: translateX(3px) rotate(-12deg) scale(1.2); }
#send-btn:active { transform: scale(0.9); }

/* Pantalla de bienvenida con vida */
.welcome-message i {
    color: var(--primary);
    animation: logoFloat 4s ease-in-out infinite;
    filter: drop-shadow(0 8px 14px rgba(66, 165, 245, 0.35));
}
.welcome-message h2 {
    background: linear-gradient(90deg, var(--primary-dark), var(--primary));
    -webkit-background-clip: text;
    background-clip: text;
    color: transparent;
    font-weight: 500;
}

/* Barras de desplazamiento finas y del color de la app */
* { scrollbar-width: thin; scrollbar-color: var(--border-color) transparent; }
::-webkit-scrollbar { width: 8px; height: 8px; }
::-webkit-scrollbar-thumb { background: var(--border-color); border-radius: 8px; }
::-webkit-scrollbar-thumb:hover { background: var(--primary); }

/* Si el movil/ordenador pide menos animacion, se respeta */
@media (prefers-reduced-motion: reduce) {
    .logo-container svg, .welcome-message i, .online-indicator, .status-dot,
    .unread-badge, .message { animation: none !important; }
    .contact-item:hover, .header-actions i:hover, .chat-header-actions i:hover,
    .header-actions .logout-icon:hover, #send-btn:hover, .btn-login:hover { transform: none; }
}

/* =========================================================
   v3.4.14 - Aspecto "botones redondos" (segun captura de referencia)
   ========================================================= */

/* Cabecera lateral en dos filas: perfil arriba, botones redondos debajo */
.sidebar-header {
    height: auto;
    flex-wrap: wrap;
    align-items: center;
    row-gap: 10px;
    padding: 10px 12px 12px;
}
.sidebar-header .header-actions {
    flex: 1 0 100%;
    justify-content: flex-start;
    gap: 8px;
    flex-wrap: wrap;
}

/* Botones: circulos azul claro con icono azul */
.header-actions i {
    width: 32px;
    height: 32px;
    line-height: 32px;
    text-align: center;
    font-size: 15px;
    border-radius: 50%;
    color: var(--primary-dark);
    background: rgba(66, 165, 245, 0.16);
    box-shadow: 0 1px 3px rgba(66, 165, 245, 0.25);
}
.header-actions i:hover {
    color: #fff;
    background: var(--primary);
    box-shadow: 0 4px 10px rgba(66, 165, 245, 0.45);
}
.header-actions .logout-icon { width: 32px; height: 32px; }

/* El menu de sonido se abre debajo de los botones, pegado a la izquierda */
.sound-settings-menu { left: 0; right: auto; top: 40px; }

/* Buscador con borde azul y brillo al pulsar */
.search-bar { padding: 4px 12px 12px; background: var(--bg-panel); }
.search-input {
    border: 2px solid var(--border-color);
    border-radius: 10px;
    height: 38px;
    transition: border-color 0.2s, box-shadow 0.25s;
}
.search-input:focus-within {
    border-color: var(--primary);
    box-shadow: 0 0 0 4px rgba(66, 165, 245, 0.18);
}

/* Fondo suave del area de chat */
.chat-messages {
    background: linear-gradient(160deg, #f5faff 0%, #e8f2ff 100%);
}
[data-theme="dark"] .chat-messages { background: none; }

/* Cabecera del chat: solo sombra suave (sin linea gruesa) */
.chat-header { box-shadow: 0 4px 14px rgba(66, 165, 245, 0.14); }

/* Bienvenida: escudo degradado con resplandor y rombos flotantes */
.welcome-message {
    position: relative;
    background: radial-gradient(circle at 50% 46%, rgba(66, 165, 245, 0.18) 0%, rgba(66, 165, 245, 0) 48%);
    overflow: hidden;
}
.welcome-message i {
    font-size: 92px;
    background: linear-gradient(120deg, #1e88e5 0%, #64b5f6 100%);
    -webkit-background-clip: text;
    background-clip: text;
    color: transparent;
    -webkit-text-fill-color: transparent;
    filter: drop-shadow(0 10px 22px rgba(66, 165, 245, 0.45));
}
.welcome-message::before,
.welcome-message::after {
    content: '';
    position: absolute;
    border-radius: 8px;
    background: rgba(66, 165, 245, 0.16);
    transform: rotate(45deg);
    animation: diamondFloat 6s ease-in-out infinite;
    pointer-events: none;
}
.welcome-message::before { width: 34px; height: 34px; top: 24%; right: 26%; }
.welcome-message::after  { width: 18px; height: 18px; bottom: 26%; right: 22%; animation-delay: -3s; }
@keyframes diamondFloat {
    0%, 100% { transform: rotate(45deg) translateY(0); }
    50%      { transform: rotate(45deg) translateY(-12px); }
}
[data-theme="dark"] .welcome-message { background: none; }

@media (prefers-reduced-motion: reduce) {
    .welcome-message::before, .welcome-message::after { animation: none !important; }
}

/* =========================================================
   v3.4.15 - Fondos, colores, stickers, reacciones, fijado, deslizar
   ========================================================= */

/* Fondos del chat (los elige cada persona) */
html[data-chatbg="balls"] .chat-messages { background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='130' height='130'%3E%3Ctext x='14' y='46' font-size='30' opacity='.22'%3E%E2%9A%BD%3C/text%3E%3Ctext x='76' y='108' font-size='30' opacity='.22'%3E%E2%9A%BD%3C/text%3E%3C/svg%3E"); background-size: 130px 130px; background-color: var(--bg-color); }
html[data-chatbg="stars"] .chat-messages { background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='130' height='130'%3E%3Ctext x='14' y='46' font-size='30' opacity='.22'%3E%E2%AD%90%3C/text%3E%3Ctext x='76' y='108' font-size='30' opacity='.22'%3E%E2%AD%90%3C/text%3E%3C/svg%3E"); background-size: 130px 130px; background-color: var(--bg-color); }
html[data-chatbg="clouds"] .chat-messages { background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='130' height='130'%3E%3Ctext x='14' y='46' font-size='30' opacity='.22'%3E%E2%98%81%EF%B8%8F%3C/text%3E%3Ctext x='76' y='108' font-size='30' opacity='.22'%3E%E2%98%81%EF%B8%8F%3C/text%3E%3C/svg%3E"); background-size: 130px 130px; background-color: var(--bg-color); }
html[data-chatbg="hearts"] .chat-messages { background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='130' height='130'%3E%3Ctext x='14' y='46' font-size='30' opacity='.22'%3E%F0%9F%92%99%3C/text%3E%3Ctext x='76' y='108' font-size='30' opacity='.22'%3E%F0%9F%92%99%3C/text%3E%3C/svg%3E"); background-size: 130px 130px; background-color: var(--bg-color); }
html[data-chatbg="dots"] .chat-messages {
    background-image: radial-gradient(rgba(66, 165, 245, 0.28) 2px, transparent 2px);
    background-size: 22px 22px;
    background-color: var(--bg-color);
}

/* Colores de las burbujas propias */
html[data-bubble="green"]  { --msg-out: #2e9e5b; }
html[data-bubble="purple"] { --msg-out: #8559d6; }
html[data-bubble="pink"]   { --msg-out: #e0568a; }
html[data-bubble="orange"] { --msg-out: #e8832a; }
html[data-bubble="teal"]   { --msg-out: #1f9d94; }

/* Selector de fondo/color en "Tu perfil" */
.look-settings { margin-top: 14px; text-align: left; }
.look-title { font-size: 12px; font-weight: 600; text-transform: uppercase; color: var(--text-secondary); margin: 10px 0 6px; }
.look-options { display: flex; flex-wrap: wrap; gap: 8px; }
.look-options button {
    border: 2px solid var(--border-color);
    background: var(--bg-panel);
    color: var(--text-primary);
    border-radius: 10px;
    min-width: 42px;
    height: 36px;
    padding: 0 8px;
    font-size: 16px;
    cursor: pointer;
    transition: transform 0.15s, border-color 0.15s, box-shadow 0.15s;
}
.look-options button:hover { transform: translateY(-2px); }
.look-options button.selected { border-color: var(--primary); box-shadow: 0 0 0 3px rgba(66, 165, 245, 0.28); }
.look-options .look-bubble-btn { width: 36px; min-width: 36px; padding: 0; border-radius: 50%; border-color: transparent; }
.look-options .look-bubble-btn.selected { border-color: var(--text-primary); }
.look-note { font-size: 12px; color: var(--text-secondary); margin-top: 8px; }

/* Panel de emojis y stickers */
.emoji-picker.emoji-panel {
    display: block;
    width: 310px;
    max-height: none;
    padding: 8px;
    overflow: visible;
}
.emoji-tabs { display: flex; gap: 4px; border-bottom: 1px solid var(--border-color); padding-bottom: 6px; margin-bottom: 6px; }
.emoji-tabs button {
    flex: 1;
    border: none;
    background: transparent;
    border-radius: 8px;
    font-size: 20px;
    padding: 4px 0;
    cursor: pointer;
    transition: background 0.2s, transform 0.15s;
}
.emoji-tabs button:hover { transform: scale(1.12); }
.emoji-tabs button.active { background: rgba(66, 165, 245, 0.2); }
.emoji-grid { display: grid; grid-template-columns: repeat(7, 1fr); gap: 4px; max-height: 190px; overflow-y: auto; }
.emoji-grid.stickers { grid-template-columns: repeat(4, 1fr); gap: 8px; }
.sticker-item { font-size: 38px; text-align: center; cursor: pointer; border-radius: 10px; padding: 2px; transition: transform 0.15s, background 0.2s; }
.sticker-item:hover { transform: scale(1.18) rotate(-4deg); background: rgba(66, 165, 245, 0.15); }

/* Stickers y emojis grandes en el chat */
.message.sticker-msg {
    background: transparent !important;
    border: none;
    box-shadow: none;
    padding: 2px 6px;
    color: var(--text-secondary);
}
.message.sticker-msg::before { display: none; }
.sticker-big { display: block; font-size: 64px; line-height: 1.1; text-align: center; animation: stickerIn 0.4s cubic-bezier(.34, 1.56, .64, 1); }
@keyframes stickerIn { from { transform: scale(0.3) rotate(-15deg); opacity: 0; } to { transform: none; opacity: 1; } }
.message.sticker-msg .time { color: var(--text-secondary); float: none; display: block; text-align: right; margin: 0; }
.message.emoji-only { font-size: 34px; line-height: 1.2; }
.message.emoji-only .time { font-size: 11px; }

/* Animación de reacciones */
.message-reactions .react-pop { animation: reactPop 0.5s cubic-bezier(.34, 1.56, .64, 1); }
@keyframes reactPop { 0% { transform: scale(0.2); } 60% { transform: scale(1.5); } 100% { transform: scale(1); } }
.reaction-burst { position: absolute; bottom: 4px; left: 50%; width: 0; height: 0; pointer-events: none; z-index: 20; }
.reaction-burst span {
    position: absolute;
    font-size: 20px;
    opacity: 0;
    animation: burstUp 1.1s ease-out forwards;
}
@keyframes burstUp {
    0%   { transform: translate(0, 0) scale(0.4); opacity: 0; }
    15%  { opacity: 1; }
    100% { transform: translate(var(--dx), var(--dy)) scale(1.3); opacity: 0; }
}
.reaction-picker .picker-action { border-left: 1px solid var(--border-color); padding-left: 6px; margin-left: 2px; }

/* Mensaje fijado */
.pinned-bar {
    align-items: center;
    gap: 10px;
    padding: 8px 14px;
    background: var(--bg-panel);
    border-bottom: 1px solid var(--border-color);
    border-left: 4px solid var(--primary);
    color: var(--text-primary);
    font-size: 13px;
    z-index: 2;
}
.pinned-bar > i.fa-thumbtack { color: var(--primary); transform: rotate(-20deg); }
.pinned-bar .pinned-text { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; cursor: pointer; }
.pinned-bar #pinned-unpin { cursor: pointer; color: var(--text-secondary); }
.pinned-bar #pinned-unpin:hover { color: var(--error); }
.message.flash-msg { animation: flashMsg 1.4s ease; }
@keyframes flashMsg { 0%, 100% { box-shadow: 0 2px 6px rgba(66, 165, 245, 0.18); } 30%, 70% { box-shadow: 0 0 0 5px rgba(66, 165, 245, 0.55); } }

/* Deslizar para responder */
.message { touch-action: pan-y; }
.message.swipe-release { transition: transform 0.25s cubic-bezier(.34, 1.56, .64, 1); }
.swipe-reply-hint {
    position: absolute;
    left: -34px;
    top: 50%;
    width: 28px;
    height: 28px;
    margin-top: -14px;
    border-radius: 50%;
    background: var(--primary);
    color: #fff;
    font-size: 13px;
    display: flex;
    align-items: center;
    justify-content: center;
    opacity: 0;
    pointer-events: none;
}

@media (prefers-reduced-motion: reduce) {
    .reaction-burst span, .message-reactions .react-pop, .sticker-big, .message.flash-msg { animation: none !important; }
}


/* =========================================================
   v3.4.16 - Pestañas del panel, actividad, control parental,
   encuestas, reenviar, confeti, tamaño de letra, sin conexión
   ========================================================= */

/* Pestañas del panel (estilo navegador) */
.admin-tabs {
    display: flex;
    gap: 4px;
    padding: 10px 16px 0;
    background: var(--bg-color);
    border-bottom: 1px solid var(--border-color);
}
.admin-tabs button {
    border: 1px solid var(--border-color);
    border-bottom: none;
    background: var(--bg-hover);
    color: var(--text-secondary);
    padding: 9px 18px;
    border-radius: 10px 10px 0 0;
    font-size: 14px;
    font-weight: 600;
    cursor: pointer;
    margin-bottom: -1px;
    transition: background 0.2s, color 0.2s;
}
.admin-tabs button:hover { color: var(--text-primary); }
.admin-tabs button.active {
    background: var(--bg-panel);
    color: var(--primary-dark);
    border-bottom: 1px solid var(--bg-panel);
}

/* Lista de actividad */
.activity-loading { padding: 30px; text-align: center; color: var(--text-secondary); }
.activity-head { display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 12px; }
.activity-head-title { font-size: 18px; font-weight: 700; color: var(--primary-dark); }
.activity-head-date { color: var(--text-secondary); font-size: 14px; }
.activity-list { display: flex; flex-direction: column; gap: 8px; }
.activity-row {
    display: flex; justify-content: space-between; align-items: center;
    background: var(--bg-color); border: 1px solid var(--border-color); border-radius: 10px;
    padding: 10px 14px; cursor: pointer; transition: transform 0.15s, box-shadow 0.15s, border-color 0.15s;
}
.activity-row:hover, .activity-row:focus-visible { transform: translateX(4px); border-color: var(--primary); box-shadow: 0 3px 10px rgba(66, 165, 245, 0.2); outline: none; }
.activity-name { display: flex; align-items: center; gap: 10px; min-width: 0; }
.activity-avatar { width: 36px; height: 36px; border-radius: 50%; object-fit: cover; flex-shrink: 0; }
.activity-name-text { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.activity-time { font-weight: 700; color: var(--primary-dark); white-space: nowrap; margin-left: 12px; }

/* Detalle de un usuario */
.activity-back { border: none; background: transparent; color: var(--primary-dark); font-size: 14px; font-weight: 600; cursor: pointer; padding: 4px 0 12px; }
.activity-back:hover { text-decoration: underline; }
.activity-card { background: var(--bg-color); border: 1px solid var(--border-color); border-radius: 12px; padding: 20px; }
.activity-username { font-size: 24px; margin-bottom: 14px; color: var(--text-primary); }
.activity-days { margin-top: 18px; display: flex; flex-direction: column; }
.activity-day-row { display: flex; justify-content: space-between; padding: 10px 4px; border-bottom: 1px solid var(--border-color); font-size: 15px; }
.activity-day-row small { color: var(--text-secondary); }
.activity-day-time { font-weight: 700; color: var(--primary-dark); }
.activity-day-row.over .activity-day-time { color: var(--error); }

/* Control parental (panel del SuperAdmin) */
.parental-section { display: flex; flex-direction: column; gap: 10px; padding: 14px; background: var(--bg-panel); border: 1px solid var(--border-color); border-radius: 12px; }
.parental-section input { padding: 10px 12px; border: 1px solid var(--border-color); border-radius: 8px; background: var(--input-bg); color: var(--text-primary); font-size: 15px; }
.parental-btn { width: 100%; }
.parental-title { font-size: 16px; color: var(--primary-dark); }
.parental-help, .parental-used { font-size: 13px; color: var(--text-secondary); }
.parental-msg { font-size: 13px; color: var(--error); min-height: 0; }
.parental-active { font-weight: 700; color: #16a34a; }
.parental-days { display: flex; gap: 6px; }
.parental-day {
    flex: 1; height: 36px; border-radius: 50%; max-width: 44px; border: 2px solid var(--border-color);
    background: var(--bg-panel); color: var(--text-secondary); font-weight: 700; cursor: pointer; transition: transform 0.15s;
}
.parental-day:hover { transform: translateY(-2px); }
.parental-day.selected { background: var(--primary); border-color: var(--primary); color: #fff; }
.parental-big { font-size: 34px; font-weight: 800; color: var(--primary-dark); text-align: center; padding: 6px 0; line-height: 1.15; }
.parental-slider { width: 100%; accent-color: var(--primary); padding: 0 !important; }
.parental-scale { display: flex; justify-content: space-between; font-size: 11px; color: var(--text-secondary); margin-top: -6px; }
.parental-inline { display: flex; gap: 8px; align-items: center; }
.parental-inline input { flex: 1; min-width: 0; }
.parental-to { color: var(--text-secondary); }
.parental-remove {
    border: none; background: #dc2626; color: #fff; padding: 12px; border-radius: 8px; font-size: 15px; font-weight: 700;
    cursor: pointer; width: 100%; transition: background 0.2s, transform 0.1s;
}
.parental-inline .parental-remove { width: auto; padding: 10px 16px; }
.parental-remove:hover { background: #b91c1c; }
.parental-remove:active { transform: scale(0.98); }
.parental-remove:disabled { opacity: 0.6; cursor: default; }

/* Pantalla de bloqueo del niño */
#parental-lock {
    position: fixed; inset: 0; z-index: 100000; display: none; align-items: center; justify-content: center;
    background: linear-gradient(160deg, #1e3a8a, #0f172a); padding: 20px;
}
.parental-lock-card {
    background: var(--bg-panel); color: var(--text-primary); border-radius: 20px; padding: 36px 28px;
    max-width: 420px; width: 100%; text-align: center; display: flex; flex-direction: column; gap: 14px;
    box-shadow: 0 20px 60px rgba(0, 0, 0, 0.5);
}
.parental-lock-card .pl-icon { font-size: 64px; }
.parental-lock-card .pl-title { font-size: 24px; }
.parental-lock-card .pl-text { color: var(--text-secondary); font-size: 16px; line-height: 1.5; }

/* Avisos */
#app-toast {
    position: fixed; left: 50%; bottom: 90px; transform: translate(-50%, 20px); background: #0f172a; color: #fff;
    padding: 12px 20px; border-radius: 24px; font-size: 14px; z-index: 99999; opacity: 0; pointer-events: none;
    transition: opacity 0.3s, transform 0.3s; max-width: 90vw; text-align: center; box-shadow: 0 6px 20px rgba(0, 0, 0, 0.35);
}
#app-toast.show { opacity: 1; transform: translate(-50%, 0); }
#offline-banner {
    display: none; position: fixed; top: 0; left: 0; right: 0; z-index: 99998; text-align: center; padding: 8px 12px;
    font-size: 14px; font-weight: 600; color: #fff;
}
#offline-banner.offline { background: #dc2626; }
#offline-banner.online { background: #16a34a; }

/* Encuestas */
#poll-btn { color: #aebac1; }
.poll-box { min-width: 220px; display: flex; flex-direction: column; gap: 6px; }
.poll-q { font-weight: 700; font-size: 15px; margin-bottom: 4px; }
.poll-opts { display: flex; flex-direction: column; gap: 6px; }
.poll-opt {
    position: relative; overflow: hidden; display: flex; justify-content: space-between; align-items: center; gap: 10px;
    border: 2px solid rgba(66, 165, 245, 0.35); background: rgba(255, 255, 255, 0.92); color: #1a2a3a;
    border-radius: 10px; padding: 8px 10px; font-size: 14px; cursor: pointer; text-align: left;
}
.poll-opt.mine { border-color: var(--primary-dark); font-weight: 700; }
.poll-bar { position: absolute; left: 0; top: 0; bottom: 0; background: rgba(66, 165, 245, 0.28); transition: width 0.4s; }
.poll-label, .poll-count { position: relative; }
.poll-count { font-size: 12px; color: #4b647c; white-space: nowrap; }
.poll-total { font-size: 11px; opacity: 0.8; }
.poll-error { color: var(--error); font-size: 13px; min-height: 18px; }
#poll-modal .modal-body { display: flex; flex-direction: column; gap: 10px; }
#poll-modal .modal-body input { padding: 11px 12px; border: 1px solid var(--border-color); border-radius: 8px; background: var(--input-bg); color: var(--text-primary); font-size: 15px; }

/* Reenviar */
.fwd-tag { font-size: 11px; opacity: 0.75; margin-bottom: 3px; font-style: italic; }
#forward-modal .modal-body { display: flex; flex-direction: column; gap: 10px; }
#forward-search { padding: 10px 12px; border: 1px solid var(--border-color); border-radius: 8px; background: var(--input-bg); color: var(--text-primary); font-size: 15px; }
#forward-list { display: flex; flex-direction: column; gap: 6px; overflow-y: auto; max-height: 50vh; }
.forward-item { display: flex; align-items: center; gap: 12px; padding: 8px 10px; border-radius: 10px; cursor: pointer; transition: background 0.15s; }
.forward-item:hover { background: var(--bg-hover); }
.forward-item img { width: 38px; height: 38px; border-radius: 50%; object-fit: cover; }
.forward-name { flex: 1; font-weight: 600; }
.forward-tag { font-size: 11px; background: rgba(99, 102, 241, 0.15); color: #6366f1; padding: 2px 8px; border-radius: 10px; }
.forward-empty { text-align: center; color: var(--text-secondary); padding: 20px; }

/* Confeti */
#confetti-layer { position: fixed; inset: 0; pointer-events: none; overflow: hidden; z-index: 99997; }
.confetti-piece { position: absolute; top: -14px; width: 9px; height: 15px; border-radius: 2px; opacity: 0; animation: confettiFall linear forwards; }
@keyframes confettiFall {
    0%   { opacity: 1; transform: translate(0, 0) rotate(0deg); }
    100% { opacity: 0.9; transform: translate(var(--drift), 105vh) rotate(720deg); }
}

/* Tamaño de letra */
html[data-fontsize="small"] .message { font-size: 12.5px; line-height: 17px; }
html[data-fontsize="large"] .message { font-size: 17.5px; line-height: 24px; }
html[data-fontsize="small"] .input-container textarea { font-size: 13px; }
html[data-fontsize="large"] .input-container textarea { font-size: 17px; }
html[data-fontsize] .message.emoji-only { font-size: 34px; line-height: 1.2; }
.look-options .look-size-btn { font-weight: 700; }

@media (max-width: 768px) {
    .parental-big { font-size: 28px; }
    .admin-tabs button { padding: 9px 12px; }
}
@media (prefers-reduced-motion: reduce) {
    .confetti-piece { animation: none !important; display: none; }
}

/* v3.4.17: avisos de conexión en la pestaña Actividad */
.activity-error { padding: 16px; color: var(--error); line-height: 1.5; background: rgba(220, 38, 38, 0.08); border-radius: 10px; margin-bottom: 14px; }
.activity-warning { padding: 10px 14px; font-size: 13px; line-height: 1.4; color: #92400e; background: #fef3c7; border-radius: 10px; margin-bottom: 12px; }

/* v3.4.18: solicitar más tiempo, aviso de 15 minutos y avisos del SuperAdmin */
.parental-lock-card .time-request-btn.sent,
#time-warning .time-request-btn.sent { background: #16a34a; color: #fff; opacity: 1; cursor: default; }
.parental-lock-card .time-request-btn:disabled:not(.sent) { opacity: 0.7; }

#time-warning {
    position: fixed; left: 50%; bottom: 24px; transform: translateX(-50%); z-index: 99990; display: none;
    flex-direction: column; align-items: center; gap: 10px; padding: 18px 22px 16px; width: min(92vw, 360px);
    background: var(--bg-panel); color: var(--text-primary); border: 2px solid #f59e0b; border-radius: 18px;
    box-shadow: 0 12px 40px rgba(0, 0, 0, 0.45); text-align: center;
}
#time-warning .tw-text { font-size: 17px; font-weight: 700; }
#time-warning .tw-request { width: 100%; padding: 12px; }
#time-warning .tw-close {
    position: absolute; top: 6px; right: 8px; background: none; border: none; color: var(--text-secondary);
    font-size: 16px; cursor: pointer; padding: 4px 8px;
}

#time-requests {
    position: fixed; top: 12px; right: 12px; z-index: 99989; display: none; flex-direction: column; gap: 8px;
    width: min(92vw, 340px);
}
.time-request-item {
    display: flex; align-items: center; gap: 10px; padding: 12px 14px; cursor: pointer;
    background: var(--bg-panel); color: var(--text-primary); border-left: 5px solid #f59e0b; border-radius: 12px;
    box-shadow: 0 8px 28px rgba(0, 0, 0, 0.4); animation: trPop 0.3s ease;
}
.time-request-item:hover { filter: brightness(1.08); }
.time-request-item .tr-body { flex: 1; min-width: 0; }
.time-request-item .tr-line { font-size: 14px; line-height: 1.35; }
.time-request-item .tr-hint { font-size: 12px; color: var(--text-secondary); margin-top: 2px; }
.time-request-item .tr-dismiss {
    background: none; border: none; color: var(--text-secondary); font-size: 16px; cursor: pointer; padding: 6px 8px;
}
@keyframes trPop { from { opacity: 0; transform: translateY(-10px); } to { opacity: 1; transform: none; } }

.activity-request {
    margin-left: 8px; font-size: 12px; font-weight: 700; color: #b45309; background: #fef3c7;
    border-radius: 10px; padding: 2px 8px; white-space: nowrap;
}
.activity-request-note {
    background: #fef3c7; color: #92400e; border: 1px solid #fcd34d; border-radius: 10px; padding: 10px 12px;
    font-size: 14px; margin-bottom: 12px; line-height: 1.4;
}

/* ═══════════════════════════════════════════════════════════════════════════
   v3.4.19 — DISEÑO ADAPTABLE (móvil, tablet y ordenador)
   Este bloque va AL FINAL a propósito: las reglas para móvil que había más arriba
   quedaban anuladas por las reglas normales que venían después.
   ═══════════════════════════════════════════════════════════════════════════ */

/* ── Todos los tamaños: nada se sale de su caja ── */
.app-container, .main-chat, .chat-messages, .sidebar { min-width: 0; }
.message { overflow-wrap: anywhere; word-break: break-word; }
.message a { overflow-wrap: anywhere; word-break: break-all; }
.chat-header-info { min-width: 0; flex: 1 1 auto; }
.chat-header-text { min-width: 0; }
.chat-header-text h2,
.chat-header-text .status { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.chat-header-actions { flex-shrink: 0; }
.user-profile { min-width: 0; }
#current-user-name { min-width: 0; overflow-wrap: anywhere; }
#current-user-name .role-badge { white-space: nowrap; }
#password-container, #password-container input { width: 100%; }
.contact-info { min-width: 0; }
.contact-name { overflow-wrap: anywhere; }
img, video, canvas { max-width: 100%; }
.modal-content { max-height: 92vh; max-height: 92dvh; }

/* ── Tablet y portátil pequeño ── */
@media (min-width: 769px) and (max-width: 1024px) {
    .sidebar { width: 36%; min-width: 270px; }
    .app-container { height: 100vh; height: 100dvh; }
    .message { max-width: 75%; }
}

/* ── Móvil (≤ 768 px) ── */
@media (max-width: 768px) {
    .app-container {
        width: 100%; max-width: 100%;
        height: 100vh; height: 100dvh;
        border-radius: 0; box-shadow: none;
    }

    /* Lista de chats a pantalla completa */
    .app-container .sidebar {
        width: 100%; min-width: 0; max-width: 100%;
        height: 100%;
        border-right: none;
        padding-top: env(safe-area-inset-top);
        padding-bottom: env(safe-area-inset-bottom);
        padding-left: env(safe-area-inset-left);
        padding-right: env(safe-area-inset-right);
    }
    .app-container .main-chat { width: 100%; }
    .app-container:not(.show-chat) .main-chat { display: none; }
    .app-container.show-chat .sidebar { display: none; }
    #btn-back-sidebar { display: block !important; }

    .sidebar-header { padding: 10px 12px 12px; }

    /* Cabecera del chat: se adapta y los nombres largos se recortan con "…" */
    .chat-header {
        height: auto; min-height: 56px;
        padding: 8px 10px;
        gap: 8px;
    }
    .chat-header-info { gap: 10px; }
    .chat-header-info img { width: 36px; height: 36px; flex-shrink: 0; }
    .chat-header-actions { gap: 4px; font-size: 18px; }
    .chat-header-actions i { padding: 8px 8px; }

    /* Mensajes y barra de escribir */
    .chat-messages { padding: 12px 10px; }
    .message { max-width: 86%; }
    .chat-input-area { gap: 8px; padding: 8px 10px; padding-bottom: calc(8px + env(safe-area-inset-bottom)); min-height: 56px; }
    .chat-input-area i { padding: 6px; }
    .input-container { min-width: 0; }
    /* 16 px evita que iPhone haga zoom al tocar un campo */
    input:not([type=range]):not([type=checkbox]):not([type=radio]):not([type=color]),
    select, textarea { font-size: 16px !important; }

    /* Ventanas emergentes: casi a pantalla completa y con scroll */
    .modal { padding: env(safe-area-inset-top) env(safe-area-inset-right) env(safe-area-inset-bottom) env(safe-area-inset-left); }
    .modal-content { width: 96%; max-width: 96%; height: auto; max-height: 94vh; max-height: 94dvh; padding: 0; border-radius: 14px; }
    #admin-modal .modal-content, #directory-modal .modal-content, #group-modal .modal-content { height: 94vh; height: 94dvh; }
    .modal-header { padding: 14px 16px; gap: 10px; }
    .modal-header h2, .modal-header h3 { font-size: 18px; min-width: 0; overflow-wrap: anywhere; }
    .modal-header i { padding: 6px; flex-shrink: 0; }
    .modal-body { padding: 14px; min-height: 0; -webkit-overflow-scrolling: touch; }
    .admin-card { padding: 14px; }
    .admin-tabs { overflow-x: auto; flex-wrap: nowrap; -webkit-overflow-scrolling: touch; }
    .admin-tabs button { white-space: nowrap; flex-shrink: 0; }
    .call-modal-content { height: 96vh; height: 96dvh; max-height: 96dvh; border-radius: 14px; }
    .call-modal-header { padding: 10px 14px; }

    /* Pantalla de entrada */
    #login-screen.active { align-items: flex-start; overflow-y: auto; padding: 16px 12px; }
    #login-screen .login-container { margin: auto; padding: 28px 22px; gap: 22px; }

    /* Avisos del control parental */
    #parental-lock { overflow-y: auto; align-items: flex-start; padding: 16px 12px; }
    .parental-lock-card { margin: auto; padding: 28px 20px; }
    .parental-lock-card .pl-icon { font-size: 52px; }
    .parental-lock-card .pl-title { font-size: 21px; }
    #time-warning { bottom: calc(14px + env(safe-area-inset-bottom)); width: 94vw; }
    #time-requests { top: calc(8px + env(safe-area-inset-top)); right: 3vw; left: 3vw; width: auto; }
    #app-toast { bottom: calc(80px + env(safe-area-inset-bottom)); }
    .parental-days { gap: 6px; }
    .parental-inline { flex-wrap: wrap; }
}

/* ── Móviles muy estrechos (≤ 360 px) ── */
@media (max-width: 360px) {
    .sidebar-header .header-actions { gap: 6px; }
    .header-actions i { width: 30px; height: 30px; line-height: 30px; font-size: 14px; }
    .chat-header-actions { gap: 2px; font-size: 16px; }
    .chat-header-actions i { padding: 8px 5px; }
    .chat-header-info img { width: 32px; height: 32px; }
    .message { max-width: 90%; }
    .contact-name { font-size: 16px; }
    .modal-content { width: 98%; max-width: 98%; }
    #login-screen .login-container { padding: 22px 16px; }
    .parental-day { width: 34px; height: 34px; }
}

/* ── Móvil o tablet en horizontal (poca altura) ── */
@media (max-height: 520px) {
    .sidebar-header { padding: 6px 12px 8px; row-gap: 6px; }
    .user-profile img { width: 32px; height: 32px; }
    .chat-header { min-height: 46px; height: auto; padding: 6px 12px; }
    .chat-header-info img { width: 32px; height: 32px; }
    .chat-input-area { min-height: 48px; padding: 6px 12px; }
    .chat-messages { padding: 10px; }
    .modal-content { max-height: 96vh; max-height: 96dvh; }
    #admin-modal .modal-content, #directory-modal .modal-content, #group-modal .modal-content { height: 96vh; height: 96dvh; }
    .modal-header { padding: 8px 14px; }
    #login-screen.active { align-items: flex-start; overflow-y: auto; padding: 10px; }
    #login-screen .login-container { margin: auto; padding: 18px 22px; gap: 12px; }
    .logo-container i { font-size: 36px; margin-bottom: 0; }
    #parental-lock { overflow-y: auto; align-items: flex-start; }
    .parental-lock-card { margin: auto; padding: 16px 20px; gap: 8px; }
    .parental-lock-card .pl-icon { font-size: 36px; }
    #time-warning { bottom: 8px; padding: 12px 16px; gap: 6px; }
}

/* Las notificaciones de "pide más tiempo" no tapan el panel de administración cuando está abierto */
body:has(#admin-modal.active) #time-requests { display: none !important; }

/* ═══ v3.4.20: borradores, programados, juegos, cumpleaños y Navidad ═══ */

/* Menú "+" */
#plus-btn { font-size: 22px; color: #aebac1; cursor: pointer; }
#plus-btn:hover { color: var(--primary); }
.plus-menu {
    display: none; position: absolute; left: 10px; bottom: calc(100% + 6px); z-index: 30;
    background: var(--bg-panel); border: 1px solid var(--border-color); border-radius: 14px;
    box-shadow: 0 10px 30px rgba(0, 0, 0, 0.25); padding: 6px; min-width: 220px; flex-direction: column; gap: 2px;
}
.plus-menu.active { display: flex; }
.plus-menu button {
    background: none; border: none; text-align: left; padding: 12px 14px; font-size: 15px; border-radius: 10px;
    cursor: pointer; color: var(--text-primary); font-family: inherit;
}
.plus-menu button:hover, .plus-menu button:active { background: var(--bg-color); }

/* Borradores */
.draft-tag { color: #dc2626; font-weight: 600; }

/* Mensajes programados */
.sched-tag {
    display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 12px; margin-bottom: 4px;
    padding: 4px 8px; border-radius: 8px; background: rgba(255, 255, 255, 0.25); font-weight: 600;
}
.sched-cancel {
    background: rgba(0, 0, 0, 0.25); color: #fff; border: none; border-radius: 10px; padding: 2px 10px;
    font-size: 12px; cursor: pointer; font-family: inherit;
}
.schedule-preview {
    background: var(--bg-color); border-left: 4px solid var(--primary); border-radius: 8px; padding: 10px 12px;
    margin-bottom: 12px; font-size: 14px; overflow-wrap: anywhere; white-space: pre-wrap;
}
.schedule-options { display: flex; flex-direction: column; gap: 8px; margin-bottom: 12px; }
.schedule-chip {
    background: var(--bg-color); border: 2px solid var(--border-color); color: var(--text-primary);
    padding: 11px 14px; border-radius: 12px; font-size: 15px; cursor: pointer; text-align: left; font-family: inherit;
}
.schedule-chip.selected { border-color: var(--primary); background: rgba(66, 165, 245, 0.15); font-weight: 600; }
#schedule-custom { width: 100%; padding: 10px; border-radius: 10px; border: 1px solid var(--border-color); background: var(--bg-panel); color: var(--text-primary); }
.schedule-label { font-size: 13px; color: var(--text-secondary); margin: 6px 0; display: block; }
.schedule-msg { color: #dc2626; font-size: 13px; min-height: 18px; margin: 8px 0; }

/* Juegos */
.game-choices { display: flex; flex-direction: column; gap: 10px; }
.game-choice {
    display: flex; align-items: center; gap: 14px; padding: 16px; border-radius: 14px; font-size: 17px; font-weight: 600;
    background: var(--bg-color); border: 2px solid var(--border-color); color: var(--text-primary); cursor: pointer; font-family: inherit;
    text-align: left;
}
.game-choice:hover, .game-choice:active { border-color: var(--primary); }
.game-choice .gc-icon { font-size: 30px; }
.game-box { min-width: 210px; display: flex; flex-direction: column; align-items: center; gap: 8px; padding: 4px 2px; }
.game-title { font-weight: 700; font-size: 15px; }
.game-players { font-size: 12px; opacity: 0.85; text-align: center; }
.game-status { font-size: 14px; font-weight: 600; text-align: center; }
.ttt-grid { display: grid; grid-template-columns: repeat(3, 52px); gap: 6px; }
.ttt-cell {
    width: 52px; height: 52px; border-radius: 10px; border: none; font-size: 28px; font-weight: 800; cursor: pointer;
    background: rgba(255, 255, 255, 0.92); color: #1e293b; display: flex; align-items: center; justify-content: center; font-family: inherit;
}
.ttt-cell.x { color: #2563eb; }
.ttt-cell.o { color: #dc2626; }
.ttt-cell:disabled { cursor: default; }
.ttt-cell:not(:disabled):hover { background: #fff; transform: scale(1.06); }
.rps-choices, .rps-reveal { display: flex; gap: 10px; justify-content: center; }
.rps-btn { width: 56px; height: 56px; border-radius: 14px; border: none; background: rgba(255, 255, 255, 0.92); font-size: 30px; cursor: pointer; }
.rps-btn:hover { transform: scale(1.08); background: #fff; }
.rps-side { text-align: center; }
.rps-icon { font-size: 44px; line-height: 1.1; }
.rps-who { font-size: 12px; opacity: 0.9; }
.game-rematch {
    background: rgba(0, 0, 0, 0.25); color: #fff; border: none; border-radius: 14px; padding: 6px 14px; cursor: pointer;
    font-size: 13px; font-family: inherit;
}
.message.received .game-rematch { background: var(--primary); }

/* Cumpleaños */
#birthday-banner { display: none; flex-direction: column; gap: 6px; padding: 8px 12px; background: var(--bg-panel); border-bottom: 1px solid var(--border-color); }
.bday-row {
    display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 12px; border-radius: 12px;
    background: var(--bg-color); font-size: 14px; border: 1px solid var(--border-color);
}
.bday-row.today { background: linear-gradient(90deg, #fef3c7, #fde68a); color: #78350f; border-color: #fcd34d; font-weight: 600; }
.bday-text { min-width: 0; overflow-wrap: anywhere; }
.bday-btn { background: #f59e0b; color: #fff; border: none; border-radius: 14px; padding: 6px 12px; font-weight: 700; cursor: pointer; flex-shrink: 0; font-family: inherit; }
.birthday-row { display: flex; gap: 8px; margin-bottom: 4px; }
.birthday-row select { flex: 1; padding: 10px; border-radius: 10px; border: 1px solid var(--border-color); background: var(--bg-panel); color: var(--text-primary); }
.snow-toggle { display: flex; align-items: center; gap: 8px; font-size: 14px; cursor: pointer; padding: 4px 0; }
#birthday-overlay {
    display: none; position: fixed; inset: 0; z-index: 99996; align-items: center; justify-content: center; padding: 20px;
    background: rgba(15, 23, 42, 0.75);
}
.bday-card { background: var(--bg-panel); color: var(--text-primary); border-radius: 22px; padding: 30px 26px; max-width: 380px; width: 100%; text-align: center; display: flex; flex-direction: column; gap: 12px; box-shadow: 0 20px 60px rgba(0, 0, 0, 0.5); animation: stickerIn 0.5s cubic-bezier(.34, 1.56, .64, 1); }
.bday-cake { font-size: 72px; line-height: 1; }
.bday-title { font-size: 24px; overflow-wrap: anywhere; }

/* Navidad */
#season-note { font-size: 12px; font-weight: 600; color: #c0392b; margin-bottom: 2px; }
html[data-season="xmas"] .sidebar-header,
html[data-season="xmas"] .chat-header {
    box-shadow: 0 5px 0 0 transparent, 0 8px 14px rgba(192, 57, 43, 0.12);
    border-image: none;
    background-image: repeating-linear-gradient(135deg, #c0392b 0 10px, #ffffff 10px 20px);
    background-size: 100% 4px; background-repeat: no-repeat; background-position: 0 100%;
}
html[data-bubble="xmas"] { --msg-out: #c0392b; }
html[data-chatbg="xmas"] .chat-messages { background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='140' height='140'%3E%3Ctext x='14' y='46' font-size='30' opacity='.22'%3E%F0%9F%8E%84%3C/text%3E%3Ctext x='78' y='110' font-size='28' opacity='.22'%3E%E2%9D%84%EF%B8%8F%3C/text%3E%3C/svg%3E"); background-size: 140px 140px; background-color: var(--bg-color); }
#snow-layer { position: fixed; inset: 0; pointer-events: none; overflow: hidden; z-index: 5; }
.snowflake { position: absolute; top: -20px; color: #fff; text-shadow: 0 0 4px rgba(120, 170, 220, 0.9); animation: snowFall linear infinite; }
@keyframes snowFall {
    0% { transform: translate3d(0, -20px, 0); }
    50% { transform: translate3d(var(--sway), 50vh, 0); }
    100% { transform: translate3d(calc(var(--sway) * -1), 105vh, 0); }
}
@media (prefers-reduced-motion: reduce) { #snow-layer { display: none; } }

@media (max-width: 768px) {
    .plus-menu { left: 8px; min-width: 200px; }
    .ttt-grid { grid-template-columns: repeat(3, 48px); }
    .ttt-cell { width: 48px; height: 48px; }
}
