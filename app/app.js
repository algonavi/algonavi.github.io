// ============================================================================
//  AlgoNavi Kontrolle (iPhone-Web-App) - Fassung 1.1 vom 05.12.2026
//  Notfall-Freigabe und Laufschrift, wie im Kontrollzentrum am PC.
//
//  - Ansehen geht OHNE PIN: Statusdatei und Laufschrift sind oeffentlich und
//    werden gegen die eingebauten oeffentlichen Schluessel 3/4 geprueft - die-
//    selben, die in den Werkzeugen der Kunden stehen.
//  - Aendern (Freigabe, Probelauf, Laufschrift veroeffentlichen) fragt nach der
//    PIN. Schluessel 3 und der GitHub-Zugang liegen NUR auf diesem Geraet,
//    verschluesselt mit der PIN (PBKDF2 600.000 Runden, AES-GCM).
//  - Einrichten in drei Schritten, jeder sofort gespeichert: laedt iOS die App
//    beim Wechsel zu NordPass neu, geht nichts verloren.
//  - Unterschrieben wird hier im Browser (ECDSA P-256, 64 Byte r||s) - byte-
//    genau wie Grace-Werkzeug.ps1. Jede neue Unterschrift wird vor dem
//    Hochladen gegen den eingebauten Schluessel 3 nachgeprueft.
//  - Die Freigabe braucht eine ausdrueckliche Auswahl der Dauer und zwei
//    Bestaetigungen; hoechstens 30 Tage.
// ============================================================================
'use strict';

const FASSUNG = '1.1';
const REPO = 'algonavi/algonavi.github.io';
const API = 'https://api.github.com/repos/' + REPO + '/contents/';
const TRESOR = 'anv-tresor-v1';
const MAX_TAGE = 30;
const PIN_RUNDEN = 600000;
const MAX_FEHLVERSUCHE = 10;
const SPERRE_NACH_MS = 3 * 60 * 1000;

// Oeffentliche Grace-Schluessel - dieselben wie in den Werkzeugen der Kunden
// (AlgoNaviLicense.cpp, g_GracePubKeys: keyId 3 aktiv, keyId 4 Reserve)
const VERTRAUT = [
    { keyId: 3, x: '9fb77de96243fd7c20c97d026e99231dd8cc5cb043642e198309686845f6f864', y: '549b3e6d60a12dcbf77d71928b0b62d6a97d88c12400b6612cef3a26496fdaf8' },
    { keyId: 4, x: '96fd0c7ece7c9f341244bdad72994ee1b853474286cc8cdcd530070296d26bc2', y: '8e3b8d521ba18b941d64f77d86a1e59eedd38c29a3ca005c5ca6974d4b397e85' }
];

// ---------------------------------------------------------------------------
//  Hilfen
// ---------------------------------------------------------------------------
function b64ZuBytes(b64) {
    const s = atob(String(b64).replace(/\s/g, ''));
    const a = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) a[i] = s.charCodeAt(i);
    return a;
}
function bytesZuB64(a) {
    let s = '';
    for (let i = 0; i < a.length; i++) s += String.fromCharCode(a[i]);
    return btoa(s);
}
function hexZuBytes(h) { const a = new Uint8Array(h.length / 2); for (let i = 0; i < a.length; i++) a[i] = parseInt(h.substr(i * 2, 2), 16); return a; }
function bytesZuHex(a) { return Array.from(a, b => b.toString(16).padStart(2, '0')).join(''); }
function b64url(b64) { return String(b64).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function iso(d) { return d.toISOString().replace(/\.\d{3}Z$/, 'Z'); }
function heuteUtc() { return new Date().toISOString().substring(0, 10); }
function tagDe(isoTag) { const m = /^(\d{4})-(\d\d)-(\d\d)/.exec(String(isoTag)); return m ? m[3] + '.' + m[2] + '.' + m[1] : String(isoTag); }
function zeitDe(isoZeit) {
    if (!isoZeit) return '-';
    const d = new Date(isoZeit);
    if (isNaN(d)) return String(isoZeit);
    return d.toLocaleDateString('de-DE', { weekday: 'short', day: '2-digit', month: '2-digit', year: 'numeric' }) + ', ' +
           d.toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit' }) + ' Uhr';
}

// JSON-Teile byte-genau wie Grace-Werkzeug.ps1 (Json-Str / Json-Arr)
function jsonStr(t) {
    t = String(t).split('\\').join('\\\\').split('"').join('\\"').split('\r').join('').split('\n').join(' ').split('\t').join(' ');
    return '"' + t + '"';
}
function jsonArr(items) {
    if (!items || items.length === 0) return '[]';
    return '[' + items.map(x => '"' + String(x).split('"').join('\\"') + '"').join(',') + ']';
}

// ---------------------------------------------------------------------------
//  Schluessel 3 (Grace) - aus NordPass: Base64 der Schluesseldatei oder das JSON selbst
// ---------------------------------------------------------------------------
function graceJson(text) {
    const t = String(text || '').trim();
    if (!t) throw new Error('Kein Schlüssel eingegeben.');
    let j;
    try { j = JSON.parse(t.startsWith('{') ? t : new TextDecoder().decode(b64ZuBytes(t))); }
    catch (e) { throw new Error('Das ist kein Grace-Schlüssel (nicht lesbar).'); }
    if (!j || !j.d || !j.x || !j.y) throw new Error('Das ist kein gültiger Grace-Schlüssel (Teile fehlen).');
    if (j.keyId !== undefined && Number(j.keyId) !== 3) throw new Error('Das ist Schlüssel ' + j.keyId + ', gebraucht wird Schlüssel 3.');
    const k3 = VERTRAUT.find(k => k.keyId === 3);
    let x = '', y = '';
    try { x = bytesZuHex(b64ZuBytes(String(j.x).replace(/-/g, '+').replace(/_/g, '/'))); y = bytesZuHex(b64ZuBytes(String(j.y).replace(/-/g, '+').replace(/_/g, '/'))); } catch (e) { }
    if (x !== k3.x || y !== k3.y) throw new Error('Das ist nicht der Schlüssel 3, den die Werkzeuge der Kunden kennen.');
    return j;
}
async function graceSchluessel(text) {
    const j = graceJson(text);
    const alg = { name: 'ECDSA', namedCurve: 'P-256' };
    const pubJwk = { kty: 'EC', crv: 'P-256', x: b64url(j.x), y: b64url(j.y), ext: true };
    const priv = await crypto.subtle.importKey('jwk', Object.assign({ d: b64url(j.d) }, pubJwk), alg, false, ['sign']);
    const pub = await crypto.subtle.importKey('jwk', pubJwk, alg, false, ['verify']);
    return { priv, pub };
}

// Unterschreiben + sofort nachpruefen. Ergebnis: "NutzlastBase64.UnterschriftBase64"
async function unterschreiben(schl, payload) {
    const bytes = new TextEncoder().encode(payload);
    const sig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, schl.priv, bytes));
    if (sig.length !== 64) throw new Error('Unterschrift hat ' + sig.length + ' Byte statt 64 - nichts hochgeladen.');
    if (!(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, schl.pub, sig, bytes)))
        throw new Error('Die neue Unterschrift ließ sich nicht bestätigen - nichts hochgeladen.');
    return bytesZuB64(bytes) + '.' + bytesZuB64(sig);
}
function nutzlast(token) {
    const teile = String(token).trim().split('.');
    if (teile.length !== 2) throw new Error('Die Datei hat nicht das Format Nutzlast.Unterschrift.');
    const bytes = b64ZuBytes(teile[0]);
    return { bytes, sig: b64ZuBytes(teile[1]), text: new TextDecoder().decode(bytes), json: JSON.parse(new TextDecoder().decode(bytes)) };
}
let vertrautCache = null;
async function vertrauteSchluessel() {
    if (vertrautCache) return vertrautCache;
    const alg = { name: 'ECDSA', namedCurve: 'P-256' };
    const liste = [];
    for (const k of VERTRAUT) {
        const jwk = { kty: 'EC', crv: 'P-256', x: b64url(bytesZuB64(hexZuBytes(k.x))), y: b64url(bytesZuB64(hexZuBytes(k.y))), ext: true };
        liste.push({ keyId: k.keyId, pub: await crypto.subtle.importKey('jwk', jwk, alg, false, ['verify']) });
    }
    vertrautCache = liste;
    return liste;
}
// Wie die Werkzeuge der Kunden: Unterschrift gegen ALLE eingebauten Schluessel,
// danach muss die keyId in der Datei zum passenden Schluessel gehoeren. Ergebnis: keyId oder 0.
async function echtheit(token) {
    try {
        const n = nutzlast(token);
        if (n.sig.length !== 64) return 0;
        for (const k of await vertrauteSchluessel()) {
            if (await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, k.pub, n.sig, n.bytes))
                return Number(n.json.keyId) === k.keyId ? k.keyId : 0;
        }
    } catch (e) { }
    return 0;
}
async function pruefen(schl, token) {
    try {
        const n = nutzlast(token);
        if (n.sig.length !== 64) return false;
        return await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, schl.pub, n.sig, n.bytes);
    } catch (e) { return false; }
}

// Nutzlasten - Aufbau und Reihenfolge wie Grace-Werkzeug.ps1 (statusdatei / mitteilung)
function statusNutzlast(an, bisIso, sperr, urls, jetzt) {
    return '{"v":1,"typ":"status","keyId":3' +
        ',"stand":"' + iso(jetzt || new Date()) + '"' +
        ',"grace":' + (an ? 'true' : 'false') +
        ',"gueltigBis":"' + (an ? bisIso : '') + '"' +
        ',"sperrliste":' + jsonArr(sperr) +
        ',"urls":' + jsonArr(urls) + '}';
}
function mitteilungNutzlast(liste, jetzt) {
    const heute = heuteUtc();
    const teile = [];
    for (const m of liste || []) {
        if (!m || !m.text || !m.gueltigBis) continue;
        if (String(m.gueltigBis) < heute) continue;
        let e = '{"text":' + jsonStr(m.text) + ',"gueltigBis":' + jsonStr(m.gueltigBis);
        if (m.email) e += ',"email":' + jsonStr(String(m.email).toLowerCase());
        teile.push(e + '}');
    }
    return '{"v":1,"typ":"mitteilung","keyId":3,"stand":"' + iso(jetzt || new Date()) + '","nachrichten":[' + teile.join(',') + ']}';
}

// Ende der Freigabe: jetzt plus gewaehlte Tage, auf die Minute abgerundet
function freigabeBis(tage, jetzt) {
    if (!(tage >= 1 && tage <= MAX_TAGE)) return null;
    const d = new Date((jetzt || new Date()).getTime() + tage * 86400000);
    d.setSeconds(0, 0);
    return d;
}

// ---------------------------------------------------------------------------
//  Tresor: Geheimnisse mit der PIN verschluesselt im Speicher dieser App
// ---------------------------------------------------------------------------
async function pinSchluessel(pin, salz) {
    const basis = await crypto.subtle.importKey('raw', new TextEncoder().encode(pin), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: salz, iterations: PIN_RUNDEN, hash: 'SHA-256' },
        basis, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
// Tresor: { v:2, salz, iv, ct, fehl, hat:{grace,github} } - "hat" verraet nur, WELCHE
// Teile schon gespeichert sind (fuer die Einrichtungsschritte), nie deren Inhalt.
async function tresorFuellen(t, key, daten) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(daten))));
    t.iv = bytesZuB64(iv); t.ct = bytesZuB64(ct);
    t.hat = { grace: !!daten.grace, github: !!daten.github };
    return t;
}
async function tresorNeu(pin) {
    const salz = crypto.getRandomValues(new Uint8Array(16));
    const key = await pinSchluessel(pin, salz);
    const t = await tresorFuellen({ v: 2, salz: bytesZuB64(salz), iv: '', ct: '', fehl: 0 }, key, {});
    return { t, key };
}
async function tresorOeffnen(t, pin) {
    const key = await pinSchluessel(pin, b64ZuBytes(t.salz));
    const klar = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64ZuBytes(t.iv) }, key, b64ZuBytes(t.ct));
    return { key, daten: JSON.parse(new TextDecoder().decode(klar)) };
}
// Fassung 1.0 kannte "hat" nicht - dort war der Tresor immer vollstaendig
function tresorFertig(t) { return !!t && (!t.hat || (!!t.hat.grace && !!t.hat.github)); }
// fuer die Pruefung in Node
async function tresorVerschluesseln(daten, pin) { const n = await tresorNeu(pin); return tresorFuellen(n.t, n.key, daten); }
async function tresorEntschluesseln(t, pin) { return (await tresorOeffnen(t, pin)).daten; }

// ---------------------------------------------------------------------------
//  GitHub
// ---------------------------------------------------------------------------
function ghKopf(zugang) {
    const k = { Accept: 'application/vnd.github+json' };
    if (zugang) k.Authorization = 'Bearer ' + zugang;
    return k;
}
async function ghLesen(zugang, datei) {
    const r = await fetch(API + datei, { headers: ghKopf(zugang), cache: 'no-store' });
    if (!r.ok) throw new Error('GitHub antwortet ' + r.status + ' beim Lesen von ' + datei + (r.status === 401 ? ' (Zugang ungültig oder abgelaufen)' : '') + '.');
    const j = await r.json();
    return { sha: j.sha, token: new TextDecoder().decode(b64ZuBytes(j.content)).trim() };
}
async function ghSchreiben(zugang, datei, inhalt, sha, nachricht) {
    const body = { message: nachricht, content: bytesZuB64(new TextEncoder().encode(inhalt)) };
    if (sha) body.sha = sha;
    const r = await fetch(API + datei, { method: 'PUT', headers: Object.assign(ghKopf(zugang), { 'Content-Type': 'application/json' }), body: JSON.stringify(body) });
    if (!r.ok) {
        let z = '';
        if (r.status === 401) z = ' (Zugang ungültig oder abgelaufen)';
        else if (r.status === 403 || r.status === 404) z = ' (Zugang darf diese Datei nicht schreiben)';
        else if (r.status === 409) z = ' (Datei wurde inzwischen geändert - bitte neu laden)';
        throw new Error('GitHub antwortet ' + r.status + ' beim Schreiben von ' + datei + z + '.');
    }
    const j = await r.json();
    return String(j.commit && j.commit.sha || '').substring(0, 7);
}
function stempel() {
    const d = new Date(), z = n => String(n).padStart(2, '0');
    return d.getFullYear() + '-' + z(d.getMonth() + 1) + '-' + z(d.getDate()) + ' ' + z(d.getHours()) + ':' + z(d.getMinutes());
}

// Fuer die Pruefung ausserhalb des Browsers (Node)
if (typeof module !== 'undefined') {
    module.exports = { jsonStr, jsonArr, graceJson, graceSchluessel, unterschreiben, nutzlast, pruefen, echtheit, statusNutzlast,
        mitteilungNutzlast, freigabeBis, tresorVerschluesseln, tresorEntschluesseln, tresorNeu, tresorOeffnen, tresorFuellen, tresorFertig,
        iso, b64ZuBytes, bytesZuB64, VERTRAUT };
}

// ===========================================================================
//  Oberflaeche
// ===========================================================================
if (typeof document !== 'undefined') {
    const $ = id => document.getElementById(id);
    let geheim = null;          // { grace, github } - nur entsperrt im Speicher
    let pinKey = null;          // aus der PIN abgeleiteter Schluessel - nur entsperrt
    let schl = null;            // { priv, pub } aus Schluessel 3
    let status = null;          // { sha, json, aktiv }
    let liveListe = [];         // Laufschrift bei GitHub
    let arbeit = [];            // Bearbeitungsstand der Laufschrift
    let zuletzt = Date.now();
    let geladenUm = 0;

    const zeige = name => { for (const s of ['einrichten', 'haupt']) $('v-' + s).hidden = (s !== name); };
    const meldung = (id, text, art) => { const e = $(id); e.textContent = text || ''; e.className = 'meldung ' + (art || ''); };
    const beschaeftigt = an => { document.body.classList.toggle('beschaeftigt', an); for (const b of document.querySelectorAll('button')) b.disabled = an || b.dataset.gesperrt === '1'; };
    const tresorLaden = () => { try { return JSON.parse(localStorage.getItem(TRESOR) || 'null'); } catch (e) { return null; } };
    const tresorSichern = t => localStorage.setItem(TRESOR, JSON.stringify(t));

    function sperrAnzeige() {
        const offen = !!(geheim && pinKey);
        $('k-sperren').hidden = !offen;
        $('k-zustand').textContent = offen ? 'Entsperrt - sperrt sich nach 3 Minuten ohne Bedienung.' : 'Ansehen ohne PIN. Zum Ändern fragt die App nach der PIN.';
    }
    function sperren() {
        geheim = null; pinKey = null; schl = null;
        sperrAnzeige();
    }
    ['click', 'touchstart', 'keydown'].forEach(ev => document.addEventListener(ev, () => { zuletzt = Date.now(); }, { passive: true }));
    setInterval(() => { if (geheim && Date.now() - zuletzt > SPERRE_NACH_MS) sperren(); }, 10000);
    document.addEventListener('visibilitychange', () => {
        if (document.hidden) return;
        if (geheim && Date.now() - zuletzt > SPERRE_NACH_MS) sperren();
        if (!$('v-haupt').hidden && Date.now() - geladenUm > 60000) allesLaden();
    });

    // ----- PIN-Abfrage (nur wenn etwas geaendert oder gespeichert wird) -----
    let pinWarte = null;
    function pinAbfragen(grund) {
        return new Promise(resolve => {
            pinWarte = resolve;
            $('d-grund').textContent = grund;
            $('d-pin').value = '';
            meldung('d-meldung', '');
            $('pin-dialog').hidden = false;
            setTimeout(() => $('d-pin').focus(), 50);
        });
    }
    function pinSchliessen(ok) {
        $('pin-dialog').hidden = true;
        const r = pinWarte; pinWarte = null;
        if (r) r(ok);
    }
    async function pinPruefen() {
        const t = tresorLaden();
        if (!t) { pinSchliessen(false); startAnzeige(); return; }
        const pin = $('d-pin').value;
        if (!pin) return;
        $('d-ok').disabled = true; $('d-abbrechen').disabled = true;
        meldung('d-meldung', 'Prüfe PIN ...');
        try {
            const o = await tresorOeffnen(t, pin);
            t.fehl = 0; tresorSichern(t);
            schl = o.daten.grace ? await graceSchluessel(o.daten.grace) : null;
            geheim = o.daten; pinKey = o.key;
            zuletzt = Date.now();
            sperrAnzeige();
            pinSchliessen(true);
        } catch (e) {
            t.fehl = (t.fehl || 0) + 1;
            $('d-pin').value = '';
            if (t.fehl >= MAX_FEHLVERSUCHE) {
                localStorage.removeItem(TRESOR);
                sperren();
                pinSchliessen(false);
                startAnzeige();
                meldung('r-meldung', MAX_FEHLVERSUCHE + ' falsche PINs - die Schlüssel wurden von diesem iPhone gelöscht. Bitte neu einrichten.', 'fehler');
            } else {
                tresorSichern(t);
                meldung('d-meldung', 'PIN falsch (' + t.fehl + ' von ' + MAX_FEHLVERSUCHE + ' Versuchen).', 'fehler');
            }
        } finally { $('d-ok').disabled = false; $('d-abbrechen').disabled = false; }
    }
    $('d-ok').addEventListener('click', pinPruefen);
    $('d-pin').addEventListener('keydown', ev => { if (ev.key === 'Enter') pinPruefen(); });
    $('d-abbrechen').addEventListener('click', () => pinSchliessen(false));
    async function entsperrt(grund) {
        if (geheim && pinKey) { zuletzt = Date.now(); return true; }
        return await pinAbfragen(grund);
    }

    // ----- Einrichten: drei Schritte, jeder sofort gespeichert -----
    function einrichtenZeigen() {
        const t = tresorLaden();
        const schritt = !t ? 'pin' : (!t.hat.grace ? 'grace' : 'github');
        const nr = { pin: 1, grace: 2, github: 3 }[schritt];
        $('r-schritt').textContent = 'Schritt ' + nr + ' von 3';
        for (const s of ['pin', 'grace', 'github']) $('r-' + s + '-teil').hidden = (s !== schritt);
        $('r-neu').hidden = !t;
        zeige('einrichten');
    }
    async function einfuegen(id) {
        try {
            const t = await navigator.clipboard.readText();
            if (t) { $(id).value = t.trim(); meldung('r-meldung', 'Eingefügt.', 'gut'); }
        } catch (e) { meldung('r-meldung', 'Einfügen ging nicht - bitte ins Feld tippen, gedrückt halten und „Einsetzen“ wählen.', 'fehler'); }
    }
    $('r-grace-einfuegen').addEventListener('click', () => einfuegen('r-grace'));
    $('r-github-einfuegen').addEventListener('click', () => einfuegen('r-github'));

    $('r-pin-ok').addEventListener('click', async () => {
        meldung('r-meldung', '');
        const p1 = $('r-pin1').value, p2 = $('r-pin2').value;
        try {
            if (!/^\d{6,}$/.test(p1)) throw new Error('Die PIN braucht mindestens 6 Ziffern.');
            if (p1 !== p2) throw new Error('Die beiden PIN-Eingaben stimmen nicht überein.');
            beschaeftigt(true);
            meldung('r-meldung', 'Speichere ...');
            const n = await tresorNeu(p1);
            tresorSichern(n.t);
            pinKey = n.key; geheim = {}; zuletzt = Date.now();
            $('r-pin1').value = ''; $('r-pin2').value = '';
            meldung('r-meldung', 'PIN gespeichert.', 'gut');
            einrichtenZeigen();
        } catch (e) { meldung('r-meldung', e.message, 'fehler'); }
        finally { beschaeftigt(false); }
    });
    $('r-grace-ok').addEventListener('click', async () => {
        meldung('r-meldung', '');
        const text = $('r-grace').value.trim();
        try {
            beschaeftigt(true);
            const s = await graceSchluessel(text);                        // prueft auch: ist es der Schluessel 3 der Kunden?
            const probe = await unterschreiben(s, '{"v":1,"typ":"probe","keyId":3}');
            if (await echtheit(probe) !== 3) throw new Error('Probe-Unterschrift passt nicht zu Schlüssel 3.');
            beschaeftigt(false);
            if (!await entsperrt('Zum Speichern von Schlüssel 3 bitte deine PIN.')) { meldung('r-meldung', 'Nicht gespeichert.', 'fehler'); return; }
            beschaeftigt(true);
            geheim.grace = text; schl = s;
            const t = tresorLaden();
            tresorSichern(await tresorFuellen(t, pinKey, geheim));
            $('r-grace').value = '';
            meldung('r-meldung', 'Schlüssel 3 geprüft und gespeichert.', 'gut');
            einrichtenZeigen();
        } catch (e) { meldung('r-meldung', e.message, 'fehler'); }
        finally { beschaeftigt(false); }
    });
    $('r-github-ok').addEventListener('click', async () => {
        meldung('r-meldung', '');
        const text = $('r-github').value.trim();
        try {
            if (!/^(github_pat_|ghp_)/.test(text)) throw new Error('Der GitHub-Zugang beginnt mit github_pat_ - bitte aus NordPass einfügen.');
            beschaeftigt(true);
            await ghLesen(text, 'mitteilung.txt');                        // Zugang wird von GitHub angenommen?
            beschaeftigt(false);
            if (!await entsperrt('Zum Speichern des GitHub-Zugangs bitte deine PIN.')) { meldung('r-meldung', 'Nicht gespeichert.', 'fehler'); return; }
            beschaeftigt(true);
            geheim.github = text;
            const t = tresorLaden();
            tresorSichern(await tresorFuellen(t, pinKey, geheim));
            $('r-github').value = '';
            try { if (navigator.storage && navigator.storage.persist) await navigator.storage.persist(); } catch (e) { }
            meldung('r-meldung', '');
            await hauptOeffnen();
            meldung('n-meldung', 'Einrichtung fertig. Ab jetzt: App öffnen und ansehen ohne PIN - nur zum Ändern fragt sie nach der PIN.', 'gut');
        } catch (e) { meldung('r-meldung', e.message, 'fehler'); }
        finally { beschaeftigt(false); }
    });
    $('r-neu').addEventListener('click', () => {
        if (!confirm('Einrichtung von vorn beginnen?\n\nDie bisher gespeicherten Schritte (PIN, Schlüssel) werden von diesem iPhone gelöscht.')) return;
        localStorage.removeItem(TRESOR);
        sperren();
        meldung('r-meldung', '');
        einrichtenZeigen();
    });

    // ----- Hauptansicht -----
    async function hauptOeffnen() {
        zeige('haupt');
        sperrAnzeige();
        reiter('notfall');
        await allesLaden();
    }
    function reiter(name) {
        for (const r of ['notfall', 'laufschrift', 'mehr']) {
            $('t-' + r).classList.toggle('aktiv', r === name);
            $('s-' + r).hidden = (r !== name);
        }
    }
    $('t-notfall').addEventListener('click', () => reiter('notfall'));
    $('t-laufschrift').addEventListener('click', () => reiter('laufschrift'));
    $('t-mehr').addEventListener('click', () => reiter('mehr'));
    $('k-sperren').addEventListener('click', sperren);
    $('k-laden').addEventListener('click', allesLaden);

    // Lesen: entsperrt ueber GitHub mit Zugang (frischester Stand), sonst die oeffentliche Datei
    async function lesen(datei) {
        if (geheim && geheim.github) return await ghLesen(geheim.github, datei);
        try {
            const r = await fetch('../' + datei + '?t=' + Date.now(), { cache: 'no-store' });
            if (r.ok) return { sha: null, token: (await r.text()).trim() };
        } catch (e) { }
        return await ghLesen(null, datei);
    }
    async function allesLaden() {
        beschaeftigt(true);
        try { await statusLaden(); } catch (e) {
            status = null;
            $('n-stand').textContent = 'Stand konnte nicht gelesen werden.'; $('n-stand').className = 'stand rot';
            $('n-info').textContent = '';
            meldung('n-meldung', 'Laden ging nicht: ' + e.message + ' Bitte „Neu laden“ tippen.', 'fehler');
        }
        try { await laufschriftLaden(); } catch (e) { meldung('l-meldung', 'Laden ging nicht: ' + e.message, 'fehler'); }
        geladenUm = Date.now();
        $('k-geladen').textContent = 'Geladen ' + new Date().toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit' }) + ' Uhr';
        beschaeftigt(false);
        knoepfe();
    }

    // ----- Notfall-Freigabe -----
    async function statusLaden() {
        const s = await lesen('status.txt');
        const echt = await echtheit(s.token);
        const j = nutzlast(s.token).json;
        const aktiv = !!echt && j.grace === true && j.gueltigBis && new Date(j.gueltigBis) > new Date();
        status = { sha: s.sha, json: j, aktiv };
        const e = $('n-stand');
        if (!echt) { e.textContent = 'ACHTUNG: Die Statusdatei ist nicht gültig unterschrieben - die Werkzeuge der Kunden beachten sie nicht.'; e.className = 'stand rot'; }
        else if (aktiv) { e.textContent = 'Freigabe ist AN - die Werkzeuge laufen ohne Lizenzserver weiter bis ' + zeitDe(j.gueltigBis) + '.'; e.className = 'stand rot'; }
        else { e.textContent = (j.grace === true ? 'Freigabe abgelaufen - wirkt nicht mehr.' : 'Freigabe ist AUS - Normalzustand.'); e.className = 'stand gruen'; }
        $('n-info').textContent = 'Statusdatei unterschrieben am ' + zeitDe(j.stand) + (echt ? ' · Unterschrift geprüft (Schlüssel ' + echt + ')' : '') +
            ((j.sperrliste || []).length ? ' · Sperrliste: ' + j.sperrliste.length + ' Einträge (bleiben erhalten)' : '');
        $('t-notfall').textContent = aktiv ? 'Notfall: AN' : 'Notfall';
        $('t-notfall').classList.toggle('alarm', aktiv);
    }
    function knoepfe() {
        const tage = Number($('n-tage').value || 0);
        const bis = freigabeBis(tage);
        $('n-bis').textContent = bis ? 'Freigabe würde gelten bis ' + zeitDe(iso(bis)) : '';
        const setze = (id, frei) => { $(id).dataset.gesperrt = frei ? '0' : '1'; $(id).disabled = !frei; };
        setze('n-an', !!status && !!bis);
        setze('n-aus', !!status && status.aktiv);
        setze('n-probe', !!status && !status.aktiv);
    }
    $('n-tage').addEventListener('change', knoepfe);

    async function freigabeSenden(an, bis) {
        meldung('n-meldung', 'Unterschreibe ...');
        beschaeftigt(true);
        try {
            const alt = await ghLesen(geheim.github, 'status.txt');
            const altJ = nutzlast(alt.token).json;
            const bisIso = an ? iso(bis) : '';
            const sperr = (altJ.sperrliste || []).map(String), urls = (altJ.urls || []).map(String);
            const tok = await unterschreiben(schl, statusNutzlast(an, bisIso, sperr, urls));
            const nj = nutzlast(tok).json;
            if (nj.typ !== 'status' || nj.keyId !== 3 || nj.grace !== !!an || nj.gueltigBis !== bisIso ||
                JSON.stringify(nj.sperrliste) !== JSON.stringify(sperr) || JSON.stringify(nj.urls) !== JSON.stringify(urls))
                throw new Error('Die unterschriebene Statusdatei enthält nicht das Erwartete - nichts hochgeladen.');
            if (await echtheit(tok) !== 3) throw new Error('Die neue Unterschrift würden die Werkzeuge der Kunden nicht annehmen - nichts hochgeladen.');
            const c = await ghSchreiben(geheim.github, 'status.txt', tok, alt.sha, 'status ' + stempel());
            const kontrolle = await ghLesen(geheim.github, 'status.txt').catch(() => null);
            const was = an ? 'Freigabe EINGESCHALTET bis ' + zeitDe(bisIso) : 'Freigabe aus (Normalzustand) unterschrieben';
            meldung('n-meldung', was + ' - bei GitHub veröffentlicht (Commit ' + c + ').' +
                (kontrolle && kontrolle.token === tok ? ' Kontrolle: GitHub liefert die neue Datei aus.' : ' GitHub zeigt noch den alten Stand - in einer Minute neu laden.') +
                ' Reserve bei Cloudflare zieht die App nicht mit.', 'gut');
            $('n-tage').value = '';
            await statusLaden();
        } catch (e) { meldung('n-meldung', 'Das hat nicht geklappt: ' + e.message, 'fehler'); }
        finally { beschaeftigt(false); knoepfe(); }
    }
    $('n-an').addEventListener('click', async () => {
        const tage = Number($('n-tage').value || 0), bis = freigabeBis(tage);
        if (!bis) { meldung('n-meldung', 'Bitte zuerst auswählen, wie lange die Freigabe gelten soll.', 'fehler'); return; }
        if (!await entsperrt('Freigabe einschalten: bitte deine PIN.')) return;
        if (!confirm('KUNDEN LÄNGER FREISCHALTEN\n\nAlle Werkzeuge der Kunden, die den Lizenzserver nicht erreichen, laufen ' + tage +
            ' Tage weiter, also bis\n' + zeitDe(iso(bis)) + '.\n\nDas gilt für alle Kunden, auch für Testkunden. Erreichen die Werkzeuge den Lizenzserver, ändert sich nichts.\n\nWeiter?')) return;
        if (!confirm('Bitte noch einmal bestätigen:\n\nFreigabe für ' + tage + ' Tage jetzt mit Schlüssel 3 unterschreiben und bei GitHub veröffentlichen?')) return;
        await freigabeSenden(true, freigabeBis(tage));
    });
    $('n-aus').addEventListener('click', async () => {
        if (!await entsperrt('Freigabe beenden: bitte deine PIN.')) return;
        if (!confirm('Freigabe beenden?\n\nDanach laufen die Werkzeuge der Kunden ohne Lizenzserver wieder nur die üblichen 72 Stunden.')) return;
        await freigabeSenden(false, null);
    });
    $('n-probe').addEventListener('click', async () => {
        if (!await entsperrt('Probelauf: bitte deine PIN.')) return;
        if (!confirm('Probelauf: Der Normalzustand (Freigabe aus) wird frisch unterschrieben und veröffentlicht. Bei den Kunden ändert sich nichts.\n\nJetzt ausführen?')) return;
        await freigabeSenden(false, null);
    });

    // ----- Laufschrift -----
    async function laufschriftLaden() {
        const m = await lesen('mitteilung.txt');
        const echt = await echtheit(m.token);
        const j = nutzlast(m.token).json;
        liveListe = (j.nachrichten || []).filter(x => x && x.text).map(x => ({ text: String(x.text), gueltigBis: String(x.gueltigBis), email: x.email ? String(x.email) : '' }));
        if (!geaendertGegen(arbeitBasis)) arbeit = liveListe.map(x => Object.assign({}, x));   // eigene, noch nicht veroeffentlichte Aenderungen bleiben stehen
        arbeitBasis = liveListe.map(x => Object.assign({}, x));
        $('l-info').textContent = 'Bei GitHub unterschrieben am ' + zeitDe(j.stand) + (echt ? ' · Unterschrift geprüft (Schlüssel ' + echt + ')' : ' · ACHTUNG: Unterschrift ungültig - die Cockpits zeigen sie nicht');
        listeZeigen();
    }
    let arbeitBasis = [];
    function geaendertGegen(basis) { return JSON.stringify(arbeit) !== JSON.stringify(basis); }
    function geaendert() { return JSON.stringify(arbeit) !== JSON.stringify(liveListe); }
    function listeZeigen() {
        const ul = $('l-liste');
        ul.innerHTML = '';
        const heute = heuteUtc();
        if (arbeit.length === 0) { const li = document.createElement('li'); li.className = 'leer'; li.textContent = '(keine Laufschrift)'; ul.appendChild(li); }
        arbeit.forEach((m, i) => {
            const li = document.createElement('li');
            const kopf = document.createElement('div'); kopf.className = 'klein';
            const istLive = liveListe.some(x => x.text === m.text && x.gueltigBis === m.gueltigBis && x.email === m.email);
            kopf.textContent = (istLive ? '' : 'NEU, noch nicht veröffentlicht · ') + (m.email ? 'an ' + m.email : 'an alle') + ' · bis ' + tagDe(m.gueltigBis) + (m.gueltigBis < heute ? ' (abgelaufen)' : '');
            if (!istLive) kopf.className = 'klein rot';
            const txt = document.createElement('div'); txt.textContent = m.text;
            const weg = document.createElement('button'); weg.className = 'klein-knopf'; weg.textContent = 'Löschen';
            weg.addEventListener('click', () => { arbeit.splice(i, 1); listeZeigen(); });
            li.append(kopf, txt, weg);
            ul.appendChild(li);
        });
        const weg = liveListe.filter(x => !arbeit.some(m => x.text === m.text && x.gueltigBis === m.gueltigBis && x.email === m.email)).length;
        $('l-offen').textContent = geaendert() ? 'Geändert - noch nicht veröffentlicht.' + (weg ? ' ' + weg + ' Mitteilung(en) zum Löschen vorgemerkt.' : '') : 'Stimmt mit GitHub überein.';
        $('l-offen').className = geaendert() ? 'klein rot' : 'klein';
    }
    $('l-text').addEventListener('input', () => { const n = $('l-text').value.length; $('l-zeichen').textContent = n + ' Zeichen' + (n > 200 ? ' - sehr lang' : ''); });
    $('l-an').addEventListener('change', () => { $('l-adressen').hidden = $('l-an').value !== 'bestimmte'; });
    (function () { const d = new Date(Date.now() + 7 * 86400000); $('l-bis').value = d.toISOString().substring(0, 10); $('l-bis').min = heuteUtc(); })();
    $('l-neu').addEventListener('click', () => {
        const text = $('l-text').value.replace(/\s+/g, ' ').trim();
        const bis = $('l-bis').value;
        if (!text) { meldung('l-meldung', 'Bitte zuerst einen Text eingeben.', 'fehler'); return; }
        if (!/^\d{4}-\d\d-\d\d$/.test(bis) || bis < heuteUtc()) { meldung('l-meldung', 'Bitte ein gültiges Datum ab heute wählen.', 'fehler'); return; }
        let ziele = [''];
        if ($('l-an').value === 'bestimmte') {
            ziele = $('l-adressen').value.split(/[,;\s]+/).map(x => x.trim()).filter(Boolean);
            if (!ziele.length) { meldung('l-meldung', 'Bei „an bestimmte“ mindestens eine E-Mail-Adresse angeben.', 'fehler'); return; }
            for (const z of ziele) if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(z)) { meldung('l-meldung', 'Keine gültige E-Mail-Adresse: ' + z, 'fehler'); return; }
        }
        for (const z of ziele) arbeit.push({ text, gueltigBis: bis, email: z ? z.toLowerCase() : '' });
        $('l-text').value = ''; $('l-adressen').value = ''; $('l-zeichen').textContent = '0 Zeichen';
        meldung('l-meldung', 'Aufgenommen - erst „Veröffentlichen“ gibt es an die Kunden.', 'gut');
        listeZeigen();
    });
    $('l-senden').addEventListener('click', async () => {
        if (!await entsperrt('Laufschrift veröffentlichen: bitte deine PIN.')) return;
        const heute = heuteUtc();
        const aktiv = arbeit.filter(m => m.gueltigBis >= heute);
        const vorschau = aktiv.length ? aktiv.map(m => '- ' + (m.email ? 'an ' + m.email : 'an alle') + ', bis ' + tagDe(m.gueltigBis) + ': ' + m.text).join('\n')
                                      : 'Die Liste ist leer. Damit verschwindet die Laufschrift bei allen Kunden.';
        if (!confirm('Diese Laufschrift geht an die Kunden:\n\n' + vorschau + '\n\nJetzt unterschreiben und veröffentlichen?')) return;
        meldung('l-meldung', 'Unterschreibe ...');
        beschaeftigt(true);
        try {
            const tok = await unterschreiben(schl, mitteilungNutzlast(aktiv));
            if ((nutzlast(tok).json.nachrichten || []).length !== aktiv.length) throw new Error('Die unterschriebene Datei enthält nicht alle Einträge - nichts hochgeladen.');
            if (await echtheit(tok) !== 3) throw new Error('Die neue Unterschrift würden die Cockpits nicht annehmen - nichts hochgeladen.');
            const alt = await ghLesen(geheim.github, 'mitteilung.txt');
            const c = await ghSchreiben(geheim.github, 'mitteilung.txt', tok, alt.sha, 'mitteilung ' + stempel());
            meldung('l-meldung', 'Laufschrift veröffentlicht (Commit ' + c + '). Die Cockpits holen sie innerhalb von 5 Minuten. Hinweis: Der Postausgang am PC weiß davon noch nichts.', 'gut');
            arbeit = []; arbeitBasis = [];
            await laufschriftLaden();
        } catch (e) { meldung('l-meldung', 'Das hat nicht geklappt: ' + e.message, 'fehler'); }
        finally { beschaeftigt(false); knoepfe(); }
    });
    $('l-verwerfen').addEventListener('click', () => { arbeit = liveListe.map(x => Object.assign({}, x)); arbeitBasis = liveListe.map(x => Object.assign({}, x)); listeZeigen(); meldung('l-meldung', ''); });

    // ----- Mehr -----
    $('m-loeschen').addEventListener('click', () => {
        if (!confirm('Schlüssel 3 und den GitHub-Zugang von diesem iPhone löschen?\n\nDanach muss die App neu eingerichtet werden.')) return;
        localStorage.removeItem(TRESOR);
        sperren();
        einrichtenZeigen();
    });
    $('m-fassung').textContent = 'AlgoNavi Kontrolle ' + FASSUNG;

    // ----- Start -----
    function startAnzeige() {
        if (tresorFertig(tresorLaden())) hauptOeffnen(); else einrichtenZeigen();
    }
    if (!window.isSecureContext || !crypto.subtle) { document.body.innerHTML = '<p style="padding:20px">Diese App braucht eine sichere Verbindung (https).</p>'; }
    else startAnzeige();
}
