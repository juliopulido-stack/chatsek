// ═══════════════════════════════════════════════════════════════════════════
// v3.4.28: Ajedrez y La Escoba (baraja española de 40 cartas)
// ═══════════════════════════════════════════════════════════════════════════
function gxRnd(arr) { return arr[Math.floor(Math.random() * arr.length)]; }
function gxShuffle(arr) {
    const a = arr.slice();
    for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; }
    return a;
}
const gxChatUi = new Map();
function gxUi(msgId) { if (!gxChatUi.has(msgId)) gxChatUi.set(msgId, {}); return gxChatUi.get(msgId); }
// ═══════════════════════════════════════════════════════════════════════════
// 13. AJEDREZ (reglas completas: enroque, al paso, coronación, jaque y mate)
// ═══════════════════════════════════════════════════════════════════════════
const CH_GLYPHS = {
    K: '♔', Q: '♕', R: '♖', B: '♗', N: '♘', P: '♙',
    k: '♚', q: '♛', r: '♜', b: '♝', n: '♞', p: '♟'
};
const CH_VALS = { P: 100, N: 320, B: 330, R: 500, Q: 900, K: 20000 };
const CH_START_COUNTS = { P: 8, N: 2, B: 2, R: 2, Q: 1 };

function chInitBoard() {
    return 'rnbqkbnrpppppppp................................PPPPPPPPRNBQKBNR';
}

function chSide(ch) {
    if (ch === '.') return '';
    return ch === ch.toUpperCase() ? 'w' : 'b';
}

function chFindKing(board, side) {
    const k = side === 'w' ? 'K' : 'k';
    return board.indexOf(k);
}

function chIsAttacked(board, sq, bySide) {
    const r = Math.floor(sq / 8), c = sq % 8;
    const isB = bySide === 'b';
    // Peón
    const pr = isB ? r - 1 : r + 1;
    const pawn = isB ? 'p' : 'P';
    if (pr >= 0 && pr < 8) {
        if (c > 0 && board[pr * 8 + c - 1] === pawn) return true;
        if (c < 7 && board[pr * 8 + c + 1] === pawn) return true;
    }
    // Caballo
    const kn = isB ? 'n' : 'N';
    for (const [dr, dc] of [[-2, -1], [-2, 1], [-1, -2], [-1, 2], [1, -2], [1, 2], [2, -1], [2, 1]]) {
        const rr = r + dr, cc = c + dc;
        if (rr >= 0 && rr < 8 && cc >= 0 && cc < 8 && board[rr * 8 + cc] === kn) return true;
    }
    // Rey
    const kg = isB ? 'k' : 'K';
    for (let dr = -1; dr <= 1; dr++) for (let dc = -1; dc <= 1; dc++) {
        if (!dr && !dc) continue;
        const rr = r + dr, cc = c + dc;
        if (rr >= 0 && rr < 8 && cc >= 0 && cc < 8 && board[rr * 8 + cc] === kg) return true;
    }
    // Torres / Damas (ortogonal)
    const rook = isB ? 'r' : 'R', queen = isB ? 'q' : 'Q', bishop = isB ? 'b' : 'B';
    for (const [dr, dc] of [[-1, 0], [1, 0], [0, -1], [0, 1]]) {
        let rr = r + dr, cc = c + dc;
        while (rr >= 0 && rr < 8 && cc >= 0 && cc < 8) {
            const p = board[rr * 8 + cc];
            if (p !== '.') { if (p === rook || p === queen) return true; break; }
            rr += dr; cc += dc;
        }
    }
    // Alfiles / Damas (diagonal)
    for (const [dr, dc] of [[-1, -1], [-1, 1], [1, -1], [1, 1]]) {
        let rr = r + dr, cc = c + dc;
        while (rr >= 0 && rr < 8 && cc >= 0 && cc < 8) {
            const p = board[rr * 8 + cc];
            if (p !== '.') { if (p === bishop || p === queen) return true; break; }
            rr += dr; cc += dc;
        }
    }
    return false;
}

function chInCheck(board, side) {
    const kSq = chFindKing(board, side);
    if (kSq < 0) return false;
    return chIsAttacked(board, kSq, side === 'w' ? 'b' : 'w');
}

function chApplyMove(board, castle, ep, mv) {
    const arr = board.split('');
    const p = arr[mv.from];
    const side = chSide(p);
    arr[mv.from] = '.';
    if (mv.epCap) {
        const capSq = side === 'w' ? mv.to + 8 : mv.to - 8;
        arr[capSq] = '.';
    }
    arr[mv.to] = mv.promo ? (side === 'w' ? mv.promo.toUpperCase() : mv.promo.toLowerCase()) : p;
    if (mv.castle === 'K') { arr[63] = '.'; arr[61] = 'R'; }
    else if (mv.castle === 'Q') { arr[56] = '.'; arr[59] = 'R'; }
    else if (mv.castle === 'k') { arr[7] = '.'; arr[5] = 'r'; }
    else if (mv.castle === 'q') { arr[0] = '.'; arr[3] = 'r'; }

    let nc = castle || '';
    const rm = (flag) => { nc = nc.replace(flag, ''); };
    if (p === 'K') { rm('K'); rm('Q'); }
    if (p === 'k') { rm('k'); rm('q'); }
    if (mv.from === 63 || mv.to === 63) rm('K');
    if (mv.from === 56 || mv.to === 56) rm('Q');
    if (mv.from === 7 || mv.to === 7) rm('k');
    if (mv.from === 0 || mv.to === 0) rm('q');

    let nextEp = -1;
    if (p.toUpperCase() === 'P' && Math.abs(mv.to - mv.from) === 16) {
        nextEp = (mv.from + mv.to) / 2;
    }
    return { board: arr.join(''), castle: nc, ep: nextEp };
}

function chPseudoMoves(board, side, castle, ep) {
    const moves = [];
    const opp = side === 'w' ? 'b' : 'w';
    const add = (from, to, extra) => {
        moves.push(Object.assign({ from, to, cap: board[to] !== '.' || !!(extra && extra.epCap) }, extra || {}));
    };

    for (let sq = 0; sq < 64; sq++) {
        const p = board[sq];
        if (chSide(p) !== side) continue;
        const r = Math.floor(sq / 8), c = sq % 8;
        const t = p.toUpperCase();

        if (t === 'P') {
            const dir = side === 'w' ? -1 : 1;
            const startR = side === 'w' ? 6 : 1;
            const promoR = side === 'w' ? 0 : 7;
            const push = (to, extra) => {
                if (Math.floor(to / 8) === promoR) {
                    ['Q', 'R', 'B', 'N'].forEach(pr => add(sq, to, Object.assign({ promo: pr }, extra || {})));
                } else add(sq, to, extra);
            };
            const nr = r + dir;
            if (nr >= 0 && nr < 8) {
                const f1 = nr * 8 + c;
                if (board[f1] === '.') {
                    push(f1);
                    if (r === startR && board[(r + dir * 2) * 8 + c] === '.') {
                        add(sq, (r + dir * 2) * 8 + c);
                    }
                }
                for (const dc of [-1, 1]) {
                    const nc = c + dc;
                    if (nc < 0 || nc >= 8) continue;
                    const tSq = nr * 8 + nc;
                    if (chSide(board[tSq]) === opp) push(tSq);
                    else if (tSq === ep) add(sq, tSq, { epCap: true });
                }
            }
        } else if (t === 'N') {
            for (const [dr, dc] of [[-2, -1], [-2, 1], [-1, -2], [-1, 2], [1, -2], [1, 2], [2, -1], [2, 1]]) {
                const rr = r + dr, cc = c + dc;
                if (rr < 0 || rr >= 8 || cc < 0 || cc >= 8) continue;
                const to = rr * 8 + cc;
                if (chSide(board[to]) !== side) add(sq, to);
            }
        } else if (t === 'B' || t === 'R' || t === 'Q') {
            const dirs = [];
            if (t !== 'B') dirs.push([-1, 0], [1, 0], [0, -1], [0, 1]);
            if (t !== 'R') dirs.push([-1, -1], [-1, 1], [1, -1], [1, 1]);
            for (const [dr, dc] of dirs) {
                let rr = r + dr, cc = c + dc;
                while (rr >= 0 && rr < 8 && cc >= 0 && cc < 8) {
                    const to = rr * 8 + cc;
                    const s = chSide(board[to]);
                    if (!s) add(sq, to);
                    else { if (s === opp) add(sq, to); break; }
                    rr += dr; cc += dc;
                }
            }
        } else if (t === 'K') {
            for (let dr = -1; dr <= 1; dr++) for (let dc = -1; dc <= 1; dc++) {
                if (!dr && !dc) continue;
                const rr = r + dr, cc = c + dc;
                if (rr < 0 || rr >= 8 || cc < 0 || cc >= 8) continue;
                const to = rr * 8 + cc;
                if (chSide(board[to]) !== side) add(sq, to);
            }
            // Enroques
            if (side === 'w' && sq === 60 && !chIsAttacked(board, 60, 'b')) {
                if ((castle || '').includes('K') && board[61] === '.' && board[62] === '.' && board[63] === 'R' &&
                    !chIsAttacked(board, 61, 'b') && !chIsAttacked(board, 62, 'b')) add(60, 62, { castle: 'K' });
                if ((castle || '').includes('Q') && board[59] === '.' && board[58] === '.' && board[57] === '.' && board[56] === 'R' &&
                    !chIsAttacked(board, 59, 'b') && !chIsAttacked(board, 58, 'b')) add(60, 58, { castle: 'Q' });
            }
            if (side === 'b' && sq === 4 && !chIsAttacked(board, 4, 'w')) {
                if ((castle || '').includes('k') && board[5] === '.' && board[6] === '.' && board[7] === 'r' &&
                    !chIsAttacked(board, 5, 'w') && !chIsAttacked(board, 6, 'w')) add(4, 6, { castle: 'k' });
                if ((castle || '').includes('q') && board[3] === '.' && board[2] === '.' && board[1] === '.' && board[0] === 'r' &&
                    !chIsAttacked(board, 3, 'w') && !chIsAttacked(board, 2, 'w')) add(4, 2, { castle: 'q' });
            }
        }
    }
    return moves;
}

function chLegalMoves(board, side, castle, ep) {
    return chPseudoMoves(board, side, castle, ep).filter(mv => {
        const res = chApplyMove(board, castle, ep, mv);
        return !chInCheck(res.board, side);
    });
}

function chSqName(sq) {
    return 'abcdefgh'[sq % 8] + (8 - Math.floor(sq / 8));
}

function chEval(board) {
    let score = 0;
    for (let sq = 0; sq < 64; sq++) {
        const p = board[sq];
        if (p === '.') continue;
        const side = chSide(p);
        const t = p.toUpperCase();
        const r = Math.floor(sq / 8), c = sq % 8;
        const center = (3.5 - Math.abs(3.5 - r)) + (3.5 - Math.abs(3.5 - c));
        let v = CH_VALS[t] || 0;
        if (t === 'P') v += (side === 'w' ? (7 - r) : r) * 8;
        else if (t === 'N' || t === 'B') v += center * 7;
        else if (t === 'Q') v += center * 2;
        score += side === 'b' ? v : -v;
    }
    return score;
}

function chNegamax(board, side, castle, ep, depth, alpha, beta) {
    const moves = chLegalMoves(board, side, castle, ep);
    if (!moves.length) {
        return chInCheck(board, side) ? (-99999 - depth) : 0;
    }
    if (depth === 0) return side === 'b' ? chEval(board) : -chEval(board);
    moves.sort((a, b) => (b.cap ? 1 : 0) - (a.cap ? 1 : 0));
    let best = -Infinity;
    for (const mv of moves) {
        const res = chApplyMove(board, castle, ep, mv);
        const v = -chNegamax(res.board, side === 'b' ? 'w' : 'b', res.castle, res.ep, depth - 1, -beta, -alpha);
        if (v > best) best = v;
        if (v > alpha) alpha = v;
        if (alpha >= beta) break;
    }
    return best;
}

function chAiMove(board, castle, ep, level) {
    const moves = chLegalMoves(board, 'b', castle, ep);
    if (!moves.length) return null;
    if (level === 'easy') return gxRnd(moves);
    const depth = level === 'hard' ? 3 : 2;
    moves.sort((a, b) => (b.cap ? 1 : 0) - (a.cap ? 1 : 0));
    let bestV = -Infinity, best = [];
    for (const mv of moves) {
        const res = chApplyMove(board, castle, ep, mv);
        const v = -chNegamax(res.board, 'w', res.castle, res.ep, depth - 1, -Infinity, Infinity);
        if (v > bestV) { bestV = v; best = [mv]; }
        else if (v === bestV) best.push(mv);
    }
    return gxRnd(best);
}

function chCapturedText(board, lostSide) {
    const counts = { P: 0, N: 0, B: 0, R: 0, Q: 0 };
    for (const ch of board) {
        if (chSide(ch) === lostSide) {
            const t = ch.toUpperCase();
            if (counts[t] !== undefined) counts[t]++;
        }
    }
    let out = '';
    ['Q', 'R', 'B', 'N', 'P'].forEach(t => {
        const missing = Math.max(0, CH_START_COUNTS[t] - counts[t]);
        const glyph = lostSide === 'w' ? CH_GLYPHS[t] : CH_GLYPHS[t.toLowerCase()];
        out += glyph.repeat(missing);
    });
    return out;
}

function chRenderBoard(board, opts) {
    opts = opts || {};
    const grid = mkEl('div', 'ch-grid');
    const legal = opts.legal || [];
    const sel = opts.selected;
    const hints = new Map();
    if (sel >= 0) legal.filter(m => m.from === sel).forEach(m => { if (!hints.has(m.to)) hints.set(m.to, m); });
    const lastFrom = opts.lastMove ? ('abcdefgh'.indexOf(opts.lastMove[0]) + (8 - Number(opts.lastMove[1])) * 8) : -1;
    const lastTo = opts.lastMove ? ('abcdefgh'.indexOf(opts.lastMove[2]) + (8 - Number(opts.lastMove[3])) * 8) : -1;
    const wCheckSq = chInCheck(board, 'w') ? chFindKing(board, 'w') : -1;
    const bCheckSq = chInCheck(board, 'b') ? chFindKing(board, 'b') : -1;
    const order = opts.flip ? Array.from({ length: 64 }, (_, i) => 63 - i) : Array.from({ length: 64 }, (_, i) => i);

    order.forEach(sq => {
        const r = Math.floor(sq / 8), c = sq % 8;
        const isLight = (r + c) % 2 === 0;
        let cls = 'ch-cell ' + (isLight ? 'light' : 'dark');
        if (sq === lastFrom || sq === lastTo) cls += ' last';
        if (sq === sel) cls += ' selected';
        if (sq === wCheckSq || sq === bCheckSq) cls += ' in-check';
        if (hints.has(sq)) cls += hints.get(sq).cap ? ' hint hint-cap' : ' hint';
        const p = board[sq];
        const cell = mkEl('button', cls);
        cell.type = 'button';
        cell.disabled = !opts.canPlay;
        if (p !== '.') {
            const sp = mkEl('span', chSide(p) === 'w' ? 'ch-piece-w' : 'ch-piece-b', CH_GLYPHS[p]);
            cell.appendChild(sp);
        }
        if (opts.canPlay && opts.onCell) {
            cell.addEventListener('click', (e) => { e.stopPropagation(); opts.onCell(sq); });
        }
        grid.appendChild(cell);
    });
    return grid;
}

function localChess(body, later) {
    let board, castle, ep, turn, sel, lastMove, over, thinking, pendingPromo, undoList, status;
    const lv = levelSelect(() => start());

    function start() {
        board = chInitBoard(); castle = 'KQkq'; ep = -1; turn = 'w';
        sel = -1; lastMove = ''; over = false; thinking = false; pendingPromo = null; undoList = [];
        status = '👉 Empiezas tú (blancas ♔)';
        draw();
    }

    function checkEnd(sideToMove) {
        const legal = chLegalMoves(board, sideToMove, castle, ep);
        if (!legal.length) {
            over = true; thinking = false;
            if (chInCheck(board, sideToMove)) {
                status = sideToMove === 'b' ? '🎉 ¡Jaque mate! ¡Ganaste!' : '😅 Jaque mate · Ganó la IA';
                if (sideToMove === 'b') fireConfetti();
            } else {
                status = '🤝 Tablas por ahogado';
            }
            return true;
        }
        return false;
    }

    function commitMove(mv) {
        undoList.push({ board, castle, ep, lastMove });
        const res = chApplyMove(board, castle, ep, mv);
        board = res.board; castle = res.castle; ep = res.ep;
        lastMove = chSqName(mv.from) + chSqName(mv.to);
        sel = -1; pendingPromo = null;
        if (checkEnd('b')) { draw(); return; }
        turn = 'b'; thinking = true;
        status = chInCheck(board, 'b') ? '⚠️ ¡Jaque! Pensando IA…' : '🤖 Pensando…';
        draw();
        later(() => {
            if (over) return;
            const ai = chAiMove(board, castle, ep, lv.get());
            if (!ai) { checkEnd('b'); draw(); return; }
            const r2 = chApplyMove(board, castle, ep, ai);
            board = r2.board; castle = r2.castle; ep = r2.ep;
            lastMove = chSqName(ai.from) + chSqName(ai.to);
            thinking = false;
            if (checkEnd('w')) { draw(); return; }
            turn = 'w';
            status = chInCheck(board, 'w') ? '⚠️ ¡Estás en jaque! Te toca' : '👉 Te toca (blancas)';
            draw();
        }, 420);
    }

    function onCell(sq) {
        if (over || thinking || turn !== 'w' || pendingPromo) return;
        const legal = chLegalMoves(board, 'w', castle, ep);
        const matches = sel >= 0 ? legal.filter(m => m.from === sel && m.to === sq) : [];
        if (matches.length) {
            if (matches.length > 1 && matches[0].promo) {
                pendingPromo = matches;
                draw();
                return;
            }
            commitMove(matches[0]);
            return;
        }
        if (chSide(board[sq]) === 'w') {
            sel = sel === sq ? -1 : sq;
            draw();
        } else {
            sel = -1; draw();
        }
    }

    function draw() {
        body.innerHTML = '';
        body.appendChild(lv.row);
        const bLost = chCapturedText(board, 'b');
        const wLost = chCapturedText(board, 'w');
        if (bLost) body.appendChild(mkEl('div', 'ch-caps', 'Comidas por ti: ' + bLost));
        const legal = (!over && !thinking && turn === 'w') ? chLegalMoves(board, 'w', castle, ep) : [];
        body.appendChild(chRenderBoard(board, { canPlay: !over && !thinking && turn === 'w', legal, selected: sel, lastMove, onCell }));
        if (wLost) body.appendChild(mkEl('div', 'ch-caps', 'Comidas por IA: ' + wLost));
        if (pendingPromo) {
            const pBar = mkEl('div', 'ch-promo-bar');
            pBar.appendChild(mkEl('span', '', 'Coronar:'));
            ['Q', 'R', 'B', 'N'].forEach(pr => {
                const b = mkEl('button', 'ch-promo-btn', CH_GLYPHS[pr]);
                b.type = 'button';
                b.addEventListener('click', () => {
                    const mv = pendingPromo.find(m => m.promo === pr);
                    if (mv) commitMove(mv);
                });
                pBar.appendChild(b);
            });
            body.appendChild(pBar);
        }
        body.appendChild(mkEl('div', 'game-status', status));
        const row = mkEl('div', 'gx-row');
        if (!over && undoList.length > 0 && !thinking) {
            const un = mkEl('button', 'gx-btn secondary', '↩️ Deshacer');
            un.type = 'button';
            un.addEventListener('click', () => {
                const prev = undoList.pop();
                board = prev.board; castle = prev.castle; ep = prev.ep; lastMove = prev.lastMove;
                sel = -1; turn = 'w'; pendingPromo = null; status = '👉 Te toca (blancas)';
                draw();
            });
            row.appendChild(un);
        }
        if (over) row.appendChild(playAgainBtn(start));
        if (row.children.length) body.appendChild(row);
    }
    start();
}

function chBuildChatBox(box, msg) {
    const g = msg.game, me = auth.currentUser.uid;
    const mySide = me === g.w ? 'w' : (me === g.b ? 'b' : '');
    const opp = me === g.w ? g.b : g.w;
    const oppSide = mySide === 'w' ? 'b' : 'w';
    const canPlay = g.status === 'playing' && g.turn === me && !!mySide;
    const ui = gxUi(msg.id);
    const ep = typeof g.ep === 'number' ? g.ep : -1;
    const legal = canPlay ? chLegalMoves(g.board, mySide, g.castle || '', ep) : [];

    box.appendChild(mkEl('div', 'game-title', '♔ Ajedrez'));
    box.appendChild(mkEl('div', 'game-players', `${nameOfUid(g.w)} (♔)  vs  ${nameOfUid(g.b)} (♚)`));
    box.appendChild(chRenderBoard(g.board, {
        canPlay, legal, selected: ui.sel !== undefined ? ui.sel : -1,
        lastMove: g.lastMove || '', flip: mySide === 'b',
        onCell: async (sq) => {
            const matches = ui.sel >= 0 ? legal.filter(m => m.from === ui.sel && m.to === sq) : [];
            if (matches.length) {
                const mv = matches.find(m => m.promo === 'Q') || matches[0];
                const res = chApplyMove(g.board, g.castle || '', ep, mv);
                const next = Object.assign({}, g, {
                    board: res.board, castle: res.castle, ep: res.ep,
                    lastMove: chSqName(mv.from) + chSqName(mv.to), turn: opp
                });
                const oppLegal = chLegalMoves(res.board, oppSide, res.castle, res.ep);
                if (!oppLegal.length) {
                    if (chInCheck(res.board, oppSide)) { next.status = 'won'; next.winner = me; next.reason = 'Jaque mate'; }
                    else { next.status = 'draw'; next.winner = ''; next.reason = 'Ahogado'; }
                }
                ui.sel = -1;
                await updateGame(msg.id, next);
                return;
            }
            if (chSide(g.board[sq]) === mySide) { ui.sel = ui.sel === sq ? -1 : sq; buildGameBox(box, msg); }
        }
    }));
    let st;
    if (g.status === 'playing') {
        const chk = mySide && chInCheck(g.board, mySide) ? '⚠️ ¡Jaque! ' : '';
        st = canPlay ? (chk + '👉 Te toca mover') : ('⏳ Turno de ' + nameOfUid(g.turn));
    } else if (g.status === 'draw') st = '🤝 Tablas (' + (g.reason || '') + ')';
    else st = (g.winner === me ? '🎉 ¡Jaque mate! ¡Ganaste!' : '😅 Ganó ' + nameOfUid(g.winner) + ' (' + (g.reason || 'mate') + ')');
    box.appendChild(mkEl('div', 'game-status', st));
    trackGameResult(msg, g.status === 'playing' ? 'playing' : 'finished', g.winner || '');
    if (g.status !== 'playing') box.appendChild(rematchBtn(msg));
}

// ═══════════════════════════════════════════════════════════════════════════
// 14. LA ESCOBA DEL 15 (Baraja española de 40 cartas con SVG propios)
// ═══════════════════════════════════════════════════════════════════════════
const ES_SUITS = ['o', 'c', 'e', 'b']; // Oros, Copas, Espadas, Bastos
const ES_RANKS = [1, 2, 3, 4, 5, 6, 7, 10, 11, 12];
const ES_SUIT_COLOR = { o: '#d97706', c: '#dc2626', e: '#1d4ed8', b: '#15803d' };
const ES_SUIT_NAME = { o: 'Oros', c: 'Copas', e: 'Espadas', b: 'Bastos' };
const ES_FACE_NAME = { 1: 'As', 10: 'Sota', 11: 'Caballo', 12: 'Rey' };

function esDeck() {
    const d = [];
    for (const s of ES_SUITS) for (const r of ES_RANKS) d.push(s + r);
    return gxShuffle(d);
}

function esParseCard(code) {
    return { code, suit: code[0], rank: Number(code.slice(1)) };
}

function esCardVal(code) {
    const r = Number(code.slice(1));
    if (r === 10) return 8;
    if (r === 11) return 9;
    if (r === 12) return 10;
    return r;
}

function esStr(arr) { return arr.filter(Boolean).join(','); }
function esParseList(s) { return s ? String(s).split(',').filter(Boolean) : []; }

function esFindCombos15(cardCode, table) {
    const target = 15 - esCardVal(cardCode);
    const results = [];
    const n = table.length;
    for (let mask = 1; mask < (1 << n); mask++) {
        let sum = 0;
        const pick = [];
        for (let i = 0; i < n; i++) {
            if (mask & (1 << i)) { sum += esCardVal(table[i]); pick.push(i); }
        }
        if (sum === target) results.push(pick);
    }
    return results;
}

function esSuitIconSvg(suit, cx, cy, size) {
    const s = size;
    if (suit === 'o') {
        return `<g transform="translate(${cx},${cy})">
            <circle r="${s}" fill="#facc15" stroke="#b45309" stroke-width="${s * 0.16}"/>
            <circle r="${s * 0.62}" fill="#fde047" stroke="#d97706" stroke-width="${s * 0.1}"/>
            <circle r="${s * 0.25}" fill="#b45309"/>
        </g>`;
    }
    if (suit === 'c') {
        return `<g transform="translate(${cx},${cy})">
            <path d="M ${-s * 0.68} ${-s * 0.72} L ${s * 0.68} ${-s * 0.72} Q ${s * 0.6} ${s * 0.25} 0 ${s * 0.3} Q ${-s * 0.6} ${s * 0.25} ${-s * 0.68} ${-s * 0.72} Z" fill="#f59e0b" stroke="#991b1b" stroke-width="${s * 0.13}"/>
            <rect x="${-s * 0.6}" y="${-s * 0.72}" width="${s * 1.2}" height="${s * 0.22}" fill="#dc2626"/>
            <rect x="${-s * 0.14}" y="${s * 0.26}" width="${s * 0.28}" height="${s * 0.45}" fill="#b45309"/>
            <rect x="${-s * 0.48}" y="${s * 0.65}" width="${s * 0.96}" height="${s * 0.2}" rx="${s * 0.08}" fill="#991b1b"/>
        </g>`;
    }
    if (suit === 'e') {
        return `<g transform="translate(${cx},${cy}) rotate(-18)">
            <path d="M 0 ${-s * 0.95} L ${s * 0.24} ${-s * 0.55} L ${s * 0.18} ${s * 0.35} L ${-s * 0.18} ${s * 0.35} L ${-s * 0.24} ${-s * 0.55} Z" fill="#60a5fa" stroke="#1e3a8a" stroke-width="${s * 0.11}"/>
            <rect x="${-s * 0.52}" y="${s * 0.32}" width="${s * 1.04}" height="${s * 0.18}" rx="${s * 0.06}" fill="#eab308" stroke="#854d0e" stroke-width="${s * 0.08}"/>
            <rect x="${-s * 0.12}" y="${s * 0.48}" width="${s * 0.24}" height="${s * 0.38}" fill="#78350f"/>
            <circle cx="0" cy="${s * 0.9}" r="${s * 0.16}" fill="#eab308"/>
        </g>`;
    }
    // Bastos
    return `<g transform="translate(${cx},${cy}) rotate(18)">
        <path d="M ${-s * 0.22} ${-s * 0.9} Q 0 ${-s * 1.05} ${s * 0.22} ${-s * 0.9} L ${s * 0.18} ${s * 0.85} L ${-s * 0.18} ${s * 0.85} Z" fill="#a16207" stroke="#451a03" stroke-width="${s * 0.11}"/>
        <ellipse cx="${-s * 0.34}" cy="${-s * 0.32}" rx="${s * 0.22}" ry="${s * 0.12}" transform="rotate(-30 ${-s * 0.34} ${-s * 0.32})" fill="#22c55e" stroke="#14532d" stroke-width="${s * 0.08}"/>
        <ellipse cx="${s * 0.34}" cy="${s * 0.12}" rx="${s * 0.22}" ry="${s * 0.12}" transform="rotate(30 ${s * 0.34} ${s * 0.12})" fill="#16a34a" stroke="#14532d" stroke-width="${s * 0.08}"/>
        <ellipse cx="${-s * 0.3}" cy="${s * 0.4}" rx="${s * 0.18}" ry="${s * 0.1}" transform="rotate(-25 ${-s * 0.3} ${s * 0.4})" fill="#22c55e" stroke="#14532d" stroke-width="${s * 0.07}"/>
    </g>`;
}

function esCardSvg(code) {
    const { suit, rank } = esParseCard(code);
    const col = ES_SUIT_COLOR[suit];
    const isSevenGold = code === 'o7';
    // Pintas clásicas en el marco superior/inferior: Oros=0, Copas=1, Espadas=2, Bastos=3
    const frameBreaks = { o: [], c: [30], e: [22, 38], b: [18, 30, 42] }[suit];
    let s = `<svg viewBox="0 0 60 90" xmlns="http://www.w3.org/2000/svg">`;
    s += `<rect width="60" height="90" rx="5" fill="${isSevenGold ? '#fefce8' : '#fffdf5'}"/>`;
    // Marco interior
    s += `<rect x="4" y="4" width="52" height="82" rx="3" fill="none" stroke="${col}" stroke-width="2.2"/>`;
    // Pintas (muescas blancas en borde superior e inferior)
    frameBreaks.forEach(bx => {
        s += `<rect x="${bx - 2.2}" y="2.2" width="4.4" height="4" fill="#fffdf5"/>`;
        s += `<rect x="${bx - 2.2}" y="83.8" width="4.4" height="4" fill="#fffdf5"/>`;
    });
    // Números en esquina
    s += `<text x="8" y="15" font-size="11" font-weight="900" font-family="Georgia,serif" fill="${col}">${rank}</text>`;
    s += `<text x="52" y="82" font-size="11" font-weight="900" font-family="Georgia,serif" fill="${col}" text-anchor="end">${rank}</text>`;

    // Centro según carta
    if (rank >= 10) {
        const bgCol = suit === 'o' ? '#fef3c7' : suit === 'c' ? '#fee2e2' : suit === 'e' ? '#dbeafe' : '#dcfce7';
        s += `<rect x="11" y="21" width="38" height="48" rx="6" fill="${bgCol}" stroke="${col}" stroke-width="1.2"/>`;
        const figure = rank === 10 ? '🧍' : (rank === 11 ? '🐎' : '👑');
        s += `<text x="30" y="47" font-size="22" text-anchor="middle">${figure}</text>`;
        s += `<text x="30" y="61" font-size="8" font-weight="900" font-family="sans-serif" fill="${col}" text-anchor="middle">${ES_FACE_NAME[rank].toUpperCase()}</text>`;
        s += esSuitIconSvg(suit, 46, 20, 6);
    } else if (rank === 1) {
        s += esSuitIconSvg(suit, 30, 45, 16);
    } else {
        const layouts = {
            2: [[30, 30], [30, 60]],
            3: [[30, 26], [30, 45], [30, 64]],
            4: [[21, 30], [39, 30], [21, 60], [39, 60]],
            5: [[20, 28], [40, 28], [30, 45], [20, 62], [40, 62]],
            6: [[20, 26], [40, 26], [20, 45], [40, 45], [20, 64], [40, 64]],
            7: [[20, 26], [40, 26], [30, 37], [20, 48], [40, 48], [20, 64], [40, 64]]
        };
        const pts = layouts[rank] || [[30, 45]];
        const iconSize = rank <= 3 ? 9 : rank <= 5 ? 7.8 : 6.8;
        pts.forEach(([x, y]) => { s += esSuitIconSvg(suit, x, y, iconSize); });
    }
    s += `</svg>`;
    return s;
}

function esCardEl(code, opts) {
    opts = opts || {};
    const b = mkEl('button', 'es-card' + (opts.selected ? ' selected' : '') + (opts.picked ? ' picked' : ''));
    b.type = 'button';
    b.disabled = !!opts.disabled;
    b.title = (ES_FACE_NAME[Number(code.slice(1))] || code.slice(1)) + ' de ' + ES_SUIT_NAME[code[0]] + ' (valor ' + esCardVal(code) + ')';
    b.innerHTML = esCardSvg(code);
    const r = Number(code.slice(1));
    if (r >= 10) b.appendChild(mkEl('span', 'es-val-badge', '=' + esCardVal(code)));
    if (opts.onClick) b.addEventListener('click', (e) => { e.stopPropagation(); opts.onClick(); });
    return b;
}

function esScoreRound(capsA, escA, capsB, escB) {
    const countOros = (c) => c.filter(x => x[0] === 'o').length;
    const countRank = (c, r) => c.filter(x => Number(x.slice(1)) === r).length;
    const has7O = (c) => c.indexOf('o7') !== -1;

    const r = {
        esc: [escA, escB],
        cartas: [capsA.length, capsB.length],
        oros: [countOros(capsA), countOros(capsB)],
        sieteOros: [has7O(capsA) ? 1 : 0, has7O(capsB) ? 1 : 0],
        sietes: [countRank(capsA, 7), countRank(capsB, 7)],
        pts: [escA, escB],
        seisesTie: false
    };
    if (r.cartas[0] > r.cartas[1]) r.pts[0]++; else if (r.cartas[1] > r.cartas[0]) r.pts[1]++;
    if (r.oros[0] > r.oros[1]) r.pts[0]++; else if (r.oros[1] > r.oros[0]) r.pts[1]++;
    if (r.sieteOros[0]) r.pts[0]++; else if (r.sieteOros[1]) r.pts[1]++;
    if (r.sietes[0] > r.sietes[1]) r.pts[0]++;
    else if (r.sietes[1] > r.sietes[0]) r.pts[1]++;
    else {
        const sA = countRank(capsA, 6), sB = countRank(capsB, 6);
        r.seisesTie = true;
        if (sA > sB) r.pts[0]++; else if (sB > sA) r.pts[1]++;
    }
    return r;
}

function esScoreTableEl(labelA, labelB, sc) {
    const tbl = mkEl('table', 'es-score-table');
    tbl.innerHTML = `<thead><tr><th>Concepto</th><th>${labelA}</th><th>${labelB}</th></tr></thead>` +
        `<tbody>
            <tr><td>🧹 Escobas</td><td>${sc.esc[0]}</td><td>${sc.esc[1]}</td></tr>
            <tr><td>🃏 Cartas</td><td>${sc.cartas[0]}${sc.cartas[0] > sc.cartas[1] ? ' (+1)' : ''}</td><td>${sc.cartas[1]}${sc.cartas[1] > sc.cartas[0] ? ' (+1)' : ''}</td></tr>
            <tr><td>🪙 Oros</td><td>${sc.oros[0]}${sc.oros[0] > sc.oros[1] ? ' (+1)' : ''}</td><td>${sc.oros[1]}${sc.oros[1] > sc.oros[0] ? ' (+1)' : ''}</td></tr>
            <tr><td>7️⃣🪙 Siete de oros</td><td>${sc.sieteOros[0] ? '✅ (+1)' : '—'}</td><td>${sc.sieteOros[1] ? '✅ (+1)' : '—'}</td></tr>
            <tr><td>7️⃣ ${sc.seisesTie ? 'Sietes (emp., seises)' : 'Sietes'}</td><td>${sc.sietes[0]}</td><td>${sc.sietes[1]}</td></tr>
            <tr><td>🏆 Total ronda</td><td>${sc.pts[0]}</td><td>${sc.pts[1]}</td></tr>
        </tbody>`;
    return tbl;
}

function esAiPlay(hand, table, level) {
    const options = [];
    hand.forEach((c, hi) => {
        const combos = esFindCombos15(c, table);
        combos.forEach(tbIdxs => {
            const capCards = [c].concat(tbIdxs.map(i => table[i]));
            let score = capCards.length * 2;
            if (tbIdxs.length === table.length) score += 25; // ¡Escoba!
            if (capCards.indexOf('o7') !== -1) score += 18;
            score += capCards.filter(x => x[0] === 'o').length * 4;
            score += capCards.filter(x => x.slice(1) === '7').length * 5;
            options.push({ hi, tbIdxs, score });
        });
    });
    if (options.length) {
        if (level === 'easy') return gxRnd(options);
        options.sort((a, b) => b.score - a.score);
        return options[0];
    }
    // No puede sumar 15: tirar carta evitando 7 de oros y sietes
    const discards = hand.map((c, hi) => {
        let bad = esCardVal(c);
        if (c === 'o7') bad += 50;
        else if (c[0] === 'o') bad += 10;
        if (c.slice(1) === '7') bad += 15;
        return { hi, tbIdxs: [], bad };
    });
    if (level === 'easy') return gxRnd(discards);
    discards.sort((a, b) => a.bad - b.bad);
    return discards[0];
}

function localEscoba(body, later) {
    let deck, table, myHand, aiHand, myCaps, aiCaps, myEsc, aiEsc, lastCap;
    let totalMe = 0, totalAi = 0;
    let turn, selHand, pickedTbl, over, thinking, banner, status, roundScore;
    const lv = levelSelect(() => { totalMe = 0; totalAi = 0; startRound(); });

    function startRound() {
        deck = esDeck();
        myHand = deck.splice(0, 3);
        aiHand = deck.splice(0, 3);
        table = deck.splice(0, 4);
        myCaps = []; aiCaps = []; myEsc = 0; aiEsc = 0; lastCap = '';
        turn = 'me'; selHand = -1; pickedTbl = []; over = false; thinking = false; banner = ''; roundScore = null;
        status = '👉 Elige una carta de tu mano (suma 15 con la mesa o tira una)';
        draw();
    }

    function maybeDealOrEnd() {
        if (!myHand.length && !aiHand.length) {
            if (deck.length >= 6) {
                myHand = deck.splice(0, 3);
                aiHand = deck.splice(0, 3);
                banner = '🃏 ¡3 cartas nuevas!';
                return false;
            }
            // Fin de ronda: el resto de la mesa va para quien capturó último
            if (table.length) {
                if (lastCap === 'ai') aiCaps.push(...table);
                else myCaps.push(...table);
                table = [];
            }
            over = true; thinking = false;
            roundScore = esScoreRound(myCaps, myEsc, aiCaps, aiEsc);
            totalMe += roundScore.pts[0];
            totalAi += roundScore.pts[1];
            status = roundScore.pts[0] > roundScore.pts[1]
                ? '🎉 ¡Ganaste esta ronda!'
                : roundScore.pts[1] > roundScore.pts[0] ? '😅 Ganó la IA esta ronda' : '🤝 ¡Empate en la ronda!';
            if (roundScore.pts[0] > roundScore.pts[1]) fireConfetti();
            return true;
        }
        return false;
    }

    function myCapture() {
        if (selHand < 0) return;
        const card = myHand[selHand];
        const sum = esCardVal(card) + pickedTbl.reduce((s, i) => s + esCardVal(table[i]), 0);
        if (pickedTbl.length && sum === 15) {
            const taken = pickedTbl.map(i => table[i]);
            myCaps.push(card, ...taken);
            table = table.filter((_, i) => pickedTbl.indexOf(i) === -1);
            myHand.splice(selHand, 1);
            lastCap = 'me';
            if (!table.length && (deck.length > 0 || myHand.length > 0 || aiHand.length > 0)) {
                myEsc++; banner = '🧹 ¡ESCOBA! (+1)'; fireConfetti();
            } else {
                banner = `✅ Capturaste ${taken.length + 1} cartas`;
            }
        } else {
            // Tirar carta a la mesa
            table.push(card);
            myHand.splice(selHand, 1);
            banner = 'Dejaste ' + (ES_FACE_NAME[Number(card.slice(1))] || card.slice(1)) + ' de ' + ES_SUIT_NAME[card[0]];
        }
        selHand = -1; pickedTbl = [];
        if (maybeDealOrEnd()) { draw(); return; }
        turn = 'ai'; thinking = true; status = '🤖 Turno de la IA…';
        draw();
        aiStep();
    }

    function aiStep() {
        later(() => {
            if (over) return;
            const mv = esAiPlay(aiHand, table, lv.get());
            const card = aiHand.splice(mv.hi, 1)[0];
            if (mv.tbIdxs && mv.tbIdxs.length) {
                const taken = mv.tbIdxs.map(i => table[i]);
                aiCaps.push(card, ...taken);
                table = table.filter((_, i) => mv.tbIdxs.indexOf(i) === -1);
                lastCap = 'ai';
                if (!table.length && (deck.length > 0 || myHand.length > 0 || aiHand.length > 0)) {
                    aiEsc++; banner = '🤖🧹 ¡Escoba de la IA!';
                } else {
                    banner = `🤖 IA suma 15 y se lleva ${taken.length + 1} cartas`;
                }
            } else {
                table.push(card);
                banner = '🤖 IA deja carta en la mesa';
            }
            thinking = false;
            if (maybeDealOrEnd()) { draw(); return; }
            turn = 'me'; status = '👉 Te toca jugar';
            draw();
        }, 620);
    }

    function draw() {
        body.innerHTML = '';
        body.appendChild(lv.row);
        body.appendChild(mkEl('div', 'es-hud', `🏆 Partido: Tú ${totalMe} - ${totalAi} IA  ·  🂠 Mazo: ${deck.length}  ·  🧹 ${myEsc}-${aiEsc}`));
        if (banner) body.appendChild(mkEl('div', 'es-banner', banner));

        if (over && roundScore) {
            body.appendChild(esScoreTableEl('Tú', 'IA', roundScore));
            body.appendChild(mkEl('div', 'game-status', status));
            const row = mkEl('div', 'gx-row');
            const nxt = mkEl('button', 'btn-login', '🔄 Siguiente ronda');
            nxt.type = 'button'; nxt.addEventListener('click', startRound);
            row.appendChild(nxt);
            body.appendChild(row);
            return;
        }

        const selCard = selHand >= 0 ? myHand[selHand] : null;
        const combos = selCard ? esFindCombos15(selCard, table) : [];
        const curSum = selCard ? (esCardVal(selCard) + pickedTbl.reduce((s, i) => s + esCardVal(table[i]), 0)) : 0;

        const tblEl = mkEl('div', 'es-table');
        if (!table.length) tblEl.appendChild(mkEl('span', '', 'Mesa vacía'));
        else table.forEach((code, i) => {
            const isPicked = pickedTbl.indexOf(i) !== -1;
            tblEl.appendChild(esCardEl(code, {
                picked: isPicked,
                disabled: !selCard || thinking || turn !== 'me',
                onClick: () => {
                    if (!selCard) return;
                    const idx = pickedTbl.indexOf(i);
                    if (idx >= 0) pickedTbl.splice(idx, 1); else pickedTbl.push(i);
                    draw();
                }
            }));
        });
        body.appendChild(tblEl);

        if (selCard) {
            const sumMsg = curSum === 15
                ? `🎯 ¡Suma 15! Pulsa "Capturar"`
                : combos.length
                    ? `Suma: ${curSum}/15 (elige cartas de la mesa que sumen ${15 - esCardVal(selCard)})`
                    : `No hay 15 con esta carta (${esCardVal(selCard)}) — puedes tirarla`;
            body.appendChild(mkEl('div', 'game-players', sumMsg));
            const row = mkEl('div', 'gx-row');
            if (curSum === 15 && pickedTbl.length) {
                const capB = mkEl('button', 'gx-btn success', '✨ ¡Capturar (15)!');
                capB.type = 'button'; capB.addEventListener('click', myCapture);
                row.appendChild(capB);
            } else if (combos.length === 1) {
                const autoB = mkEl('button', 'gx-btn success', '✨ Capturar 15');
                autoB.type = 'button';
                autoB.addEventListener('click', () => { pickedTbl = combos[0].slice(); myCapture(); });
                row.appendChild(autoB);
            }
            const dropB = mkEl('button', 'gx-btn secondary', '⬇️ Tirar a la mesa');
            dropB.type = 'button';
            dropB.addEventListener('click', () => { pickedTbl = []; myCapture(); });
            row.appendChild(dropB);
            body.appendChild(row);
        }

        const handEl = mkEl('div', 'es-hand');
        myHand.forEach((code, i) => {
            handEl.appendChild(esCardEl(code, {
                selected: selHand === i,
                disabled: thinking || turn !== 'me',
                onClick: () => {
                    if (selHand === i) { selHand = -1; pickedTbl = []; }
                    else {
                        selHand = i;
                        const cs = esFindCombos15(code, table);
                        pickedTbl = cs.length === 1 ? cs[0].slice() : [];
                    }
                    draw();
                }
            }));
        });
        body.appendChild(handEl);
        body.appendChild(mkEl('div', 'game-status', status));
    }
    startRound();
}

function esBuildChatBox(box, msg) {
    const g = msg.game, me = auth.currentUser.uid;
    const other = me === g.a ? g.b : g.a;
    const hands = g.hands || {}, caps = g.caps || {}, esc = g.esc || {};
    const myHand = esParseList(hands[me] || '');
    const oppHand = esParseList(hands[other] || '');
    const tbl = esParseList(g.table || '');
    const deck = esParseList(g.deck || '');
    const canPlay = g.status === 'playing' && g.turn === me;
    const ui = gxUi(msg.id);
    if (!Array.isArray(ui.picked)) ui.picked = [];

    box.appendChild(mkEl('div', 'game-title', '🧹 La Escoba (baraja española)'));
    box.appendChild(mkEl('div', 'es-hud', `🂠 Mazo: ${deck.length}  ·  ${nameOfUid(other)}: ${oppHand.length} cartas  ·  🧹 ${esc[me] || 0}-${esc[other] || 0}`));

    if (g.status !== 'playing') {
        const sc = esScoreRound(esParseList(caps[me] || ''), esc[me] || 0, esParseList(caps[other] || ''), esc[other] || 0);
        box.appendChild(esScoreTableEl('Tú', nameOfUid(other), sc));
        box.appendChild(mkEl('div', 'game-status', g.status === 'draw' ? '🤝 Empate' : (g.winner === me ? '🎉 ¡Ganaste!' : '😅 Ganó ' + nameOfUid(g.winner))));
        trackGameResult(msg, 'finished', g.winner || '');
        box.appendChild(rematchBtn(msg));
        return;
    }

    const selCard = (ui.sel !== undefined && ui.sel >= 0 && myHand[ui.sel]) ? myHand[ui.sel] : null;
    const tblEl = mkEl('div', 'es-table');
    if (!tbl.length) tblEl.appendChild(mkEl('span', '', 'Mesa vacía'));
    else tbl.forEach((code, i) => {
        tblEl.appendChild(esCardEl(code, {
            picked: ui.picked.indexOf(i) !== -1,
            disabled: !canPlay || !selCard,
            onClick: () => {
                const ix = ui.picked.indexOf(i);
                if (ix >= 0) ui.picked.splice(ix, 1); else ui.picked.push(i);
                buildGameBox(box, msg);
            }
        }));
    });
    box.appendChild(tblEl);

    const commitMove = async (dropOnly) => {
        if (!selCard) return;
        const nMyHand = myHand.slice(); nMyHand.splice(ui.sel, 1);
        let nTbl = tbl.slice();
        let nDeck = deck.slice();
        let nMyCaps = esParseList(caps[me] || '');
        let nOppCaps = esParseList(caps[other] || '');
        let nMyEsc = esc[me] || 0;
        let lastCap = g.lastCap || '';
        const sum = esCardVal(selCard) + ui.picked.reduce((s, i) => s + esCardVal(tbl[i]), 0);
        if (!dropOnly && ui.picked.length && sum === 15) {
            nMyCaps.push(selCard, ...ui.picked.map(i => tbl[i]));
            nTbl = tbl.filter((_, i) => ui.picked.indexOf(i) === -1);
            lastCap = me;
            if (!nTbl.length && (nDeck.length || nMyHand.length || oppHand.length)) nMyEsc++;
        } else {
            nTbl.push(selCard);
        }
        let nHands = Object.assign({}, hands, { [me]: esStr(nMyHand) });
        let nStatus = 'playing', nWinner = '', nReason = '';
        if (!nMyHand.length && !oppHand.length) {
            if (nDeck.length >= 6) {
                nHands[me] = esStr(nDeck.splice(0, 3));
                nHands[other] = esStr(nDeck.splice(0, 3));
            } else {
                if (nTbl.length) {
                    if (lastCap === other) nOppCaps.push(...nTbl); else nMyCaps.push(...nTbl);
                    nTbl = [];
                }
                const sc = esScoreRound(nMyCaps, nMyEsc, nOppCaps, esc[other] || 0);
                nStatus = sc.pts[0] === sc.pts[1] ? 'draw' : 'won';
                nWinner = sc.pts[0] > sc.pts[1] ? me : (sc.pts[1] > sc.pts[0] ? other : '');
                nReason = `${sc.pts[0]}-${sc.pts[1]}`;
            }
        }
        ui.sel = -1; ui.picked = [];
        await updateGame(msg.id, Object.assign({}, g, {
            deck: esStr(nDeck), table: esStr(nTbl), hands: nHands,
            caps: Object.assign({}, caps, { [me]: esStr(nMyCaps), [other]: esStr(nOppCaps) }),
            esc: Object.assign({}, esc, { [me]: nMyEsc }),
            lastCap, turn: other, status: nStatus, winner: nWinner, reason: nReason
        }));
    };

    if (canPlay && selCard) {
        const combos = esFindCombos15(selCard, tbl);
        const curSum = esCardVal(selCard) + ui.picked.reduce((s, i) => s + esCardVal(tbl[i]), 0);
        const row = mkEl('div', 'gx-row');
        if (curSum === 15 && ui.picked.length) {
            const b = mkEl('button', 'gx-btn success', '✨ Capturar (15)'); b.type = 'button';
            b.addEventListener('click', (e) => { e.stopPropagation(); commitMove(false); });
            row.appendChild(b);
        } else if (combos.length === 1) {
            const b = mkEl('button', 'gx-btn success', '✨ Capturar 15'); b.type = 'button';
            b.addEventListener('click', (e) => { e.stopPropagation(); ui.picked = combos[0].slice(); commitMove(false); });
            row.appendChild(b);
        }
        const dr = mkEl('button', 'gx-btn secondary', '⬇️ Tirar'); dr.type = 'button';
        dr.addEventListener('click', (e) => { e.stopPropagation(); commitMove(true); });
        row.appendChild(dr);
        box.appendChild(row);
    }

    if (me === g.a || me === g.b) {
        const he = mkEl('div', 'es-hand');
        myHand.forEach((code, i) => {
            he.appendChild(esCardEl(code, {
                selected: ui.sel === i, disabled: !canPlay,
                onClick: () => {
                    if (ui.sel === i) { ui.sel = -1; ui.picked = []; }
                    else {
                        ui.sel = i;
                        const cs = esFindCombos15(code, tbl);
                        ui.picked = cs.length === 1 ? cs[0].slice() : [];
                    }
                    buildGameBox(box, msg);
                }
            }));
        });
        box.appendChild(he);
    }
    box.appendChild(mkEl('div', 'game-status', canPlay ? '👉 Te toca jugar (suma 15 o tira)' : '⏳ Turno de ' + nameOfUid(g.turn)));
}
