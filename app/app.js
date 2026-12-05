// ============================================================================
//  AlgoNavi Kontrolle (iPhone-Web-App) - Fassung 1.0 vom 05.12.2026
//  Notfall-Freigabe und Laufschrift, wie im Kontrollzentrum am PC.
//
//  - Schluessel 3 (Grace) und der GitHub-Zugang liegen NUR auf diesem Geraet,
//    verschluesselt mit der eigenen PIN (PBKDF2 600.000 Runden, AES-GCM).
//    Sie verlassen das Geraet nie - an GitHub geht nur der Zugang selbst.
//  - Unterschrieben wird hier im Browser (ECDSA P-256, Unterschrift 64 Byte
//    r||s) - byte-genau dasselbe Format wie Grace-Werkzeug.ps1. Jede neue
//    Unterschrift wird vor dem Hochladen nachgeprueft.
//  - Die Freigabe braucht eine ausdrueckliche Auswahl der Dauer und zwei
//    Bestaetigungen; hoechstens 30 Tage.
// ============================================================================
'use strict';

const FASSUNG = '1.0';
const REPO = 'algonavi/algonavi.github.io';
const API = 'https://api.github.com/repos/' + REPO + '/contents/';
const TRESOR = 'anv-tresor-v1';
const MAX_TAGE = 30;
const PIN_RUNDEN = 600000;
const MAX_FEHLVERSUCHE = 10;
const SPERRE_NACH_MS = 3 * 60 * 1000;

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
async function tresorVerschluesseln(daten, pin) {
    const salz = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const k = await pinSchluessel(pin, salz);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, new TextEncoder().encode(JSON.stringify(daten))));
    return { v: 1, salz: bytesZuB64(salz), iv: bytesZuB64(iv), ct: bytesZuB64(ct), fehl: 0 };
}
async function tresorEntschluesseln(t, pin) {
    const k = await pinSchluessel(pin, b64ZuBytes(t.salz));
    const klar = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64ZuBytes(t.iv) }, k, b64ZuBytes(t.ct));
    return JSON.parse(new TextDecoder().decode(klar));
}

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
    module.exports = { jsonStr, jsonArr, graceJson, graceSchluessel, unterschreiben, nutzlast, pruefen, statusNutzlast,
        mitteilungNutzlast, freigabeBis, tresorVerschluesseln, tresorEntschluesseln, iso, b64ZuBytes, bytesZuB64 };
}

// ===========================================================================
//  Oberflaeche
// ===========================================================================
if (typeof document !== 'undefined') {
    const $ = id => document.getElementById(id);
    let geheim = null;          // { grace, github } - nur entsperrt im Speicher
    let schl = null;            // { priv, pub }
    let status = null;          // { sha, json, aktiv }
    let liveListe = [];         // Laufschrift bei GitHub
    let arbeit = [];            // Bearbeitungsstand der Laufschrift
    let zuletzt = Date.now();

    const zeige = name => { for (const s of ['einrichten', 'entsperren', 'haupt']) $('v-' + s).hidden = (s !== name); };
    const meldung = (id, text, art) => { const e = $(id); e.textContent = text || ''; e.className = 'meldung ' + (art || ''); };
    const beschaeftigt = an => { document.body.classList.toggle('beschaeftigt', an); for (const b of document.querySelectorAll('button')) b.disabled = an || b.dataset.gesperrt === '1'; };
    const tresorLaden = () => { try { return JSON.parse(localStorage.getItem(TRESOR) || 'null'); } catch (e) { return null; } };

    function sperren() {
        geheim = null; schl = null;
        $('e-pin').value = '';
        if (tresorLaden()) { zeige('entsperren'); meldung('e-meldung', 'Gesperrt. Bitte PIN eingeben.'); } else zeige('einrichten');
    }
    ['click', 'touchstart', 'keydown'].forEach(ev => document.addEventListener(ev, () => { zuletzt = Date.now(); }, { passive: true }));
    setInterval(() => { if (geheim && Date.now() - zuletzt > SPERRE_NACH_MS) sperren(); }, 10000);
    document.addEventListener('visibilitychange', () => { if (!document.hidden && geheim && Date.now() - zuletzt > SPERRE_NACH_MS) sperren(); });

    // ----- Einrichten -----
    $('r-speichern').addEventListener('click', async () => {
        meldung('r-meldung', '');
        const grace = $('r-grace').value.trim(), github = $('r-github').value.trim();
        const p1 = $('r-pin1').value, p2 = $('r-pin2').value;
        try {
            if (!/^\d{6,}$/.test(p1)) throw new Error('Die PIN braucht mindestens 6 Ziffern.');
            if (p1 !== p2) throw new Error('Die beiden PIN-Eingaben stimmen nicht überein.');
            if (!/^(github_pat_|ghp_)/.test(github)) throw new Error('Der GitHub-Zugang beginnt mit github_pat_ - bitte aus NordPass einfügen.');
            beschaeftigt(true);
            const s = await graceSchluessel(grace);
            await unterschreiben(s, '{"v":1,"typ":"probe"}');
            // Zugang pruefen: Laufschrift mit dem Zugang lesen
            await ghLesen(github, 'mitteilung.txt');
            localStorage.setItem(TRESOR, JSON.stringify(await tresorVerschluesseln({ grace, github }, p1)));
            ['r-grace', 'r-github', 'r-pin1', 'r-pin2'].forEach(id => $(id).value = '');
            geheim = { grace, github }; schl = s;
            await hauptOeffnen();
        } catch (e) { meldung('r-meldung', e.message, 'fehler'); }
        finally { beschaeftigt(false); }
    });

    // ----- Entsperren -----
    async function entsperren() {
        const t = tresorLaden();
        if (!t) { zeige('einrichten'); return; }
        const pin = $('e-pin').value;
        if (!pin) return;
        beschaeftigt(true);
        meldung('e-meldung', 'Prüfe PIN ...');
        try {
            const g = await tresorEntschluesseln(t, pin);
            t.fehl = 0; localStorage.setItem(TRESOR, JSON.stringify(t));
            schl = await graceSchluessel(g.grace);
            geheim = g;
            $('e-pin').value = '';
            await hauptOeffnen();
        } catch (e) {
            t.fehl = (t.fehl || 0) + 1;
            if (t.fehl >= MAX_FEHLVERSUCHE) {
                localStorage.removeItem(TRESOR);
                zeige('einrichten');
                meldung('r-meldung', MAX_FEHLVERSUCHE + ' falsche PINs - die Schlüssel wurden von diesem iPhone gelöscht. Bitte neu einrichten.', 'fehler');
            } else {
                localStorage.setItem(TRESOR, JSON.stringify(t));
                meldung('e-meldung', 'PIN falsch (' + t.fehl + ' von ' + MAX_FEHLVERSUCHE + ' Versuchen).', 'fehler');
            }
            $('e-pin').value = '';
        } finally { beschaeftigt(false); }
    }
    $('e-los').addEventListener('click', entsperren);
    $('e-pin').addEventListener('keydown', ev => { if (ev.key === 'Enter') entsperren(); });

    // ----- Hauptansicht -----
    async function hauptOeffnen() {
        zeige('haupt');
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

    async function allesLaden() {
        beschaeftigt(true);
        try { await statusLaden(); } catch (e) { meldung('n-meldung', e.message, 'fehler'); }
        try { await laufschriftLaden(); } catch (e) { meldung('l-meldung', e.message, 'fehler'); }
        beschaeftigt(false);
        knoepfe();
    }

    // ----- Notfall-Freigabe -----
    async function statusLaden() {
        const s = await ghLesen(geheim.github, 'status.txt');
        const echt = await pruefen(schl, s.token);
        const j = nutzlast(s.token).json;
        const aktiv = j.grace === true && j.gueltigBis && new Date(j.gueltigBis) > new Date();
        status = { sha: s.sha, json: j, aktiv };
        const e = $('n-stand');
        if (aktiv) { e.textContent = 'Freigabe ist AN - die Werkzeuge laufen ohne Lizenzserver weiter bis ' + zeitDe(j.gueltigBis) + '.'; e.className = 'stand rot'; }
        else { e.textContent = (j.grace === true ? 'Freigabe abgelaufen - wirkt nicht mehr.' : 'Freigabe ist AUS - Normalzustand.'); e.className = 'stand gruen'; }
        $('n-info').textContent = 'Statusdatei unterschrieben am ' + zeitDe(j.stand) + (echt ? ' · Unterschrift geprüft' : ' · ACHTUNG: Unterschrift passt nicht zu Schlüssel 3') +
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
        if (!confirm('KUNDEN LÄNGER FREISCHALTEN\n\nAlle Werkzeuge der Kunden, die den Lizenzserver nicht erreichen, laufen ' + tage +
            ' Tage weiter, also bis\n' + zeitDe(iso(bis)) + '.\n\nDas gilt für alle Kunden, auch für Testkunden. Erreichen die Werkzeuge den Lizenzserver, ändert sich nichts.\n\nWeiter?')) return;
        if (!confirm('Bitte noch einmal bestätigen:\n\nFreigabe für ' + tage + ' Tage jetzt mit Schlüssel 3 unterschreiben und bei GitHub veröffentlichen?')) return;
        await freigabeSenden(true, bis);
    });
    $('n-aus').addEventListener('click', async () => {
        if (!confirm('Freigabe beenden?\n\nDanach laufen die Werkzeuge der Kunden ohne Lizenzserver wieder nur die üblichen 72 Stunden.')) return;
        await freigabeSenden(false, null);
    });
    $('n-probe').addEventListener('click', async () => {
        if (!confirm('Probelauf: Der Normalzustand (Freigabe aus) wird frisch unterschrieben und veröffentlicht. Bei den Kunden ändert sich nichts.\n\nJetzt ausführen?')) return;
        await freigabeSenden(false, null);
    });

    // ----- Laufschrift -----
    async function laufschriftLaden() {
        const m = await ghLesen(geheim.github, 'mitteilung.txt');
        const echt = await pruefen(schl, m.token);
        const j = nutzlast(m.token).json;
        liveListe = (j.nachrichten || []).filter(x => x && x.text).map(x => ({ text: String(x.text), gueltigBis: String(x.gueltigBis), email: x.email ? String(x.email) : '' }));
        arbeit = liveListe.map(x => Object.assign({}, x));
        $('l-info').textContent = 'Bei GitHub unterschrieben am ' + zeitDe(j.stand) + (echt ? ' · Unterschrift geprüft' : ' · ACHTUNG: Unterschrift passt nicht zu Schlüssel 3');
        listeZeigen();
    }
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
            const alt = await ghLesen(geheim.github, 'mitteilung.txt');
            const c = await ghSchreiben(geheim.github, 'mitteilung.txt', tok, alt.sha, 'mitteilung ' + stempel());
            meldung('l-meldung', 'Laufschrift veröffentlicht (Commit ' + c + '). Die Cockpits holen sie innerhalb von 5 Minuten. Hinweis: Der Postausgang am PC weiß davon noch nichts.', 'gut');
            await laufschriftLaden();
        } catch (e) { meldung('l-meldung', 'Das hat nicht geklappt: ' + e.message, 'fehler'); }
        finally { beschaeftigt(false); knoepfe(); }
    });
    $('l-verwerfen').addEventListener('click', () => { arbeit = liveListe.map(x => Object.assign({}, x)); listeZeigen(); meldung('l-meldung', ''); });

    // ----- Mehr -----
    $('m-loeschen').addEventListener('click', () => {
        if (!confirm('Schlüssel 3 und den GitHub-Zugang von diesem iPhone löschen?\n\nDanach muss die App neu eingerichtet werden.')) return;
        localStorage.removeItem(TRESOR);
        geheim = null; schl = null;
        zeige('einrichten');
    });
    $('m-fassung').textContent = 'AlgoNavi Kontrolle ' + FASSUNG;

    // ----- Start -----
    if (!window.isSecureContext || !crypto.subtle) { document.body.innerHTML = '<p style="padding:20px">Diese App braucht eine sichere Verbindung (https).</p>'; }
    else if (tresorLaden()) zeige('entsperren'); else zeige('einrichten');
}
