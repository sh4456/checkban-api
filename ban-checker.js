// Standalone ban-checker extracted from bail-lite (github.com/Lord-Samuel/bail-lite)
// lib/Socket/ban-checker.js + lib/Defaults/ban-checker.js
// Self-contained: only dependency is libsignal (for Curve). No WhatsApp session needed —
// each check is a stateless HTTPS call to v.whatsapp.net/v2/exist with throwaway creds.
import { createHash, randomBytes } from 'crypto';
import * as curve from 'libsignal/src/curve.js';

const KEY_BUNDLE_TYPE = Buffer.from([5]);
const generateSignalPubKey = (pubKey) =>
    pubKey.length === 33 ? pubKey : Buffer.concat([KEY_BUNDLE_TYPE, pubKey]);

export const Curve = {
    generateKeyPair: () => {
        const { pubKey, privKey } = curve.generateKeyPair();
        return { private: Buffer.from(privKey), public: Buffer.from(pubKey.slice(1)) };
    },
    sign: (privateKey, buf) => curve.calculateSignature(privateKey, buf)
};

export const signedKeyPair = (identityKeyPair, keyId) => {
    const preKey = Curve.generateKeyPair();
    const pubKey = generateSignalPubKey(preKey.public);
    const signature = Curve.sign(identityKeyPair.private, pubKey);
    return { keyPair: preKey, signature, keyId };
};

const md5 = (data) => createHash('md5').update(data).digest();
const generateRegistrationId = () => {
    const buf = randomBytes(2);
    return (buf[0] << 8) | buf[1];
};
const initAuthCreds = () => {
    const identityKey = Curve.generateKeyPair();
    return {
        noiseKey: Curve.generateKeyPair(),
        pairingEphemeralKeyPair: Curve.generateKeyPair(),
        signedIdentityKey: identityKey,
        signedPreKey: signedKeyPair(identityKey, 1),
        registrationId: generateRegistrationId()
    };
};

// ── from lib/Defaults/ban-checker.js ──
const WA_VERSION = '2.26.38.1';
const WA_VERSION_HASH = createHash('md5').update(WA_VERSION).digest('hex');

export const MOBILE_REGISTRATION_ENDPOINT = 'https://v.whatsapp.net/v2';
export const MOBILE_USERAGENT = `WhatsApp/${WA_VERSION} iOS/17.5.1 Device/Apple-iPhone_13Mini`;
export const MOBILE_TOKEN = Buffer.from(
    '0a1mLfGUIBVrMKF1RdvLI5lkRBvof6vn0fD2QRSM' + WA_VERSION_HASH
);
export const MOBILE_COUNTRY_CODE = '';

export const GRAPHQL_ENDPOINT = 'https://graph.whatsapp.com/graphql';
export const GRAPHQL_ACCESS_TOKEN = 'WA|1015890928915437|3201f239340c1c8ec6262a6dad04200e';
export const GRAPHQL_BAN_STATUS_DOC_ID = '25573756098908502';

const COUNTRY_CODES = [
    '1', '7', '20', '27', '30', '31', '32', '33', '34', '36', '39', '40', '41', '43', '44', '45', '46', '47', '48', '49',
    '51', '52', '53', '54', '55', '56', '57', '58', '60', '61', '62', '63', '64', '65', '66', '81', '82', '84', '86',
    '90', '91', '92', '93', '94', '95', '98', '211', '212', '213', '216', '218', '220', '221', '222', '223', '224', '225',
    '226', '227', '228', '229', '230', '231', '232', '233', '234', '235', '236', '237', '238', '239', '240', '241', '242',
    '243', '244', '245', '246', '248', '249', '250', '251', '252', '253', '254', '255', '256', '257', '258', '260', '261',
    '262', '263', '264', '265', '266', '267', '268', '269', '290', '291', '297', '298', '299', '350', '351', '352', '353',
    '354', '355', '356', '357', '358', '359', '370', '371', '372', '373', '374', '375', '376', '377', '378', '380', '381',
    '382', '383', '385', '386', '389', '420', '421', '423', '500', '501', '502', '503', '504', '505', '506', '507', '508', '509',
    '590', '591', '592', '593', '594', '595', '596', '597', '598', '599', '670', '672', '673', '674', '675', '676', '677',
    '678', '679', '680', '681', '685', '686', '687', '688', '689', '690', '692', '850', '852', '853', '855', '856', '880',
    '886', '960', '961', '962', '963', '964', '965', '966', '967', '968', '970', '971', '972', '973', '974', '975', '976',
    '977', '992', '993', '994', '995', '996', '998'
].sort((a, b) => b.length - a.length);

const PLACEHOLDER = /^REPLACE_WITH_/;
const cleanNumber = (value) => String(value || '').replace(/[\s().\-/]/g, '').replace(/^00/, '');

export const normalizePhone = (value, options = {}) => {
    const raw = cleanNumber(value && typeof value === 'object' ? value.number : value).replace(/^\+/, '');
    if (!/^\d{6,15}$/.test(raw)) throw new TypeError('number must be an international phone number');
    const requestedCountry = String(options.countryCode || MOBILE_COUNTRY_CODE || '').replace(/\D/g, '');
    const countryCode = requestedCountry || COUNTRY_CODES.find((code) => raw.startsWith(code));
    if (!countryCode || !raw.startsWith(countryCode)) throw new TypeError('number must include a recognized country calling code');
    const nationalNumber = raw.slice(countryCode.length);
    if (!nationalNumber) throw new TypeError('number is missing its national part');
    return { countryCode, nationalNumber, e164: `+${raw}` };
};

const urlEncode = (value) => encodeURIComponent(String(value)).replace(/%25([0-9a-f]{2})/gi, '%$1');
const urlHex = (buffer) => [...buffer].map((byte) => `%${byte.toString(16).padStart(2, '0')}`).join('');

const makeRegistrationParams = (countryCode, nationalNumber) => {
    const creds = initAuthCreds();
    const eRegId = Buffer.alloc(4);
    eRegId.writeInt32BE(creds.registrationId);
    const eSkeyId = Buffer.alloc(3);
    eSkeyId.writeUIntBE(creds.signedPreKey.keyId, 0, 3);
    return {
        cc: countryCode,
        in: nationalNumber,
        Rc: '0', lg: 'en', lc: 'GB', mistyped: '6',
        authkey: Buffer.from(creds.noiseKey.public).toString('base64url'),
        e_regid: eRegId.toString('base64url'),
        e_keytype: 'BQ',
        e_ident: Buffer.from(creds.signedIdentityKey.public).toString('base64url'),
        e_skey_id: eSkeyId.toString('base64url'),
        e_skey_val: Buffer.from(creds.signedPreKey.keyPair.public).toString('base64url'),
        e_skey_sig: Buffer.from(creds.signedPreKey.signature).toString('base64url'),
        network_ratio_type: '1',
        expid: randomBytes(16).toString('base64url'),
        simnum: '1', hasinrc: '1',
        pid: String(Math.floor(Math.random() * 1000)),
        id: urlHex(randomBytes(16)),
        token: Buffer.from(md5(Buffer.concat([MOBILE_TOKEN, Buffer.from(nationalNumber)]))).toString('hex')
    };
};

const requestJson = async (url, options = {}) => {
    const response = await fetch(url, { signal: AbortSignal.timeout(options.timeoutMs ?? 15000), ...options, headers: { 'User-Agent': MOBILE_USERAGENT, ...(options.headers || {}) } });
    let body = null;
    let parsed = true;
    try { body = await response.json(); } catch { body = {}; parsed = false; }
    return { response, body, parsed };
};

const getBanDetails = async (appealToken) => {
    if (!appealToken || PLACEHOLDER.test(GRAPHQL_ACCESS_TOKEN) || PLACEHOLDER.test(GRAPHQL_BAN_STATUS_DOC_ID)) return null;
    const { response, body } = await requestJson(GRAPHQL_ENDPOINT, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            variables: JSON.stringify({ app_id: 'dev.app.id', request_token: appealToken }),
            access_token: GRAPHQL_ACCESS_TOKEN,
            doc_id: GRAPHQL_BAN_STATUS_DOC_ID,
            lang: 'en_GB'
        })
    });
    if (!response.ok) return null;
    return body?.data?.whatsapp_support_ban_appeal_status || null;
};

const result = (number, status, isBanned = false, isNeedOfficialWa = false, banInfo = null) =>
    ({ number, status, isBanned, isNeedOfficialWa, banInfo });

const getDiagnostic = (response, body) => {
    const bodyObject = body && typeof body === 'object' && !Array.isArray(body) ? body : {};
    const nestedData = bodyObject.data && typeof bodyObject.data === 'object' && !Array.isArray(bodyObject.data)
        ? bodyObject.data : {};
    const keys = Object.keys(bodyObject).sort();
    const bodyValues = Object.fromEntries(
        Object.entries(bodyObject)
            .filter(([k]) => k !== 'login' && k !== 'silent_auth_uri')
            .map(([k, v]) => [k, typeof v === 'object' && v !== null ? `[${Array.isArray(v) ? 'array' : 'object'}]` : v])
    );
    return {
        httpStatus: Number.isInteger(response?.status) ? response.status : null,
        ok: response?.ok === true,
        contentType: response?.headers?.get?.('content-type') || null,
        bodyKeys: keys,
        bodyValues,
        dataKeys: Object.keys(nestedData).sort(),
        signals: {
            hasReason: Object.prototype.hasOwnProperty.call(bodyObject, 'reason'),
            hasError: Object.prototype.hasOwnProperty.call(bodyObject, 'error'),
            hasStatus: Object.prototype.hasOwnProperty.call(bodyObject, 'status'),
            hasAppealToken: Boolean(bodyObject.appeal_token || bodyObject.appealToken || nestedData.appeal_token),
            hasBanFields: Boolean(bodyObject.ban_type || bodyObject.banType || bodyObject.violation_type || bodyObject.violationType)
        }
    };
};

const withDiagnostic = (value, diagnostic) => diagnostic ? { ...value, diagnostics: diagnostic } : value;

const isRegistrationPrecheck = (body) => {
    if (!body || typeof body !== 'object') return false;
    return (
        body.send_sms_eligible !== undefined ||
        body.voice_wait !== undefined ||
        body.sms_wait !== undefined ||
        body.email_otp_eligible !== undefined ||
        body.silent_auth_eligible !== undefined ||
        body.wa_old_eligible !== undefined ||
        body.flash_type !== undefined
    );
};

const extractServiceData = (body) => {
    if (!isRegistrationPrecheck(body)) return null;
    return {
        smsEligible:         body.send_sms_eligible === '1' || body.send_sms_eligible === 1 || body.send_sms_eligible === true,
        voiceEligible:       body.voice_length !== undefined && body.voice_length !== '0',
        emailOtpEligible:    body.email_otp_eligible === '1' || body.email_otp_eligible === 1 || body.email_otp_eligible === true,
        silentAuthEligible:  body.silent_auth_eligible === '1' || body.silent_auth_eligible === 1 || body.silent_auth_eligible === true,
        waOldEligible:       body.wa_old_eligible === '1' || body.wa_old_eligible === 1 || body.wa_old_eligible === true,
        smsWaitSeconds:      body.sms_wait   !== undefined ? parseInt(body.sms_wait,   10) : null,
        voiceWaitSeconds:    body.voice_wait !== undefined ? parseInt(body.voice_wait, 10) : null,
        emailOtpWaitSeconds: body.email_otp_wait !== undefined ? parseInt(body.email_otp_wait, 10) : null,
        smsLength:           body.sms_length   !== undefined ? parseInt(body.sms_length,   10) : null,
        voiceLength:         body.voice_length !== undefined ? parseInt(body.voice_length, 10) : null,
        flashType:           body.flash_type   || null,
        autoconfType:        body.autoconf_type || null,
        fallbackMethods:     body.fallback_methods || null,
    };
};

const toIso = (seconds) => {
    const n = Number(seconds);
    return Number.isFinite(n) && n > 0 ? new Date(n * 1000).toISOString() : null;
};

// Normalise WhatsApp's verdict fields once, so every branch reads the same values.
const readVerdict = (body) => {
    const data = body && typeof body === 'object' ? body : {};
    return {
        reason: String(data.reason || data.error || '').toLowerCase(),
        statusField: String(data.status || '').toLowerCase(),
        failureReason: String(data.failure_reason || '').toLowerCase(),
        param: data.param || null,
        appealToken: data.appeal_token || data.appealToken || data?.data?.appeal_token || null,
        inAppBanAppeal: data.in_app_ban_appeal === 1 || data.in_app_ban_appeal === '1',
        violationType: data.violation_type || data.violationType || null
    };
};

export const checkBanStatus = async (number, options = {}) => {
    const normalized = normalizePhone(number, options);
    const params = makeRegistrationParams(normalized.countryCode, normalized.nationalNumber);
    const query = Object.entries(params).map(([key, value]) => `${key}=${urlEncode(value)}`).join('&');
    const { response, body, parsed } = await requestJson(`${MOBILE_REGISTRATION_ENDPOINT}/exist?${query}`);
    const diagnostic = options.diagnostic === true ? getDiagnostic(response, body) : null;
    const v = readVerdict(body);

    if (response.status === 429 || /rate.?limit|too.?many/.test(v.reason)) {
        return withDiagnostic(result(normalized.e164, 'rate_limited'), diagnostic);
    }

    // ── BANNED. WhatsApp answers status=fail + reason=blocked + appeal_token (+ in_app_ban_appeal=1)
    // for suspended accounts. This must be tested BEFORE any "looks fine" branch, otherwise a
    // suspended number is reported as active.
    if (v.appealToken || v.inAppBanAppeal || /banned|ban\b|temporar|perman/.test(v.reason)) {
        const details = v.appealToken ? await getBanDetails(v.appealToken) : null;
        const banType = body?.ban_type || body?.banType
            || (v.reason.includes('perman') ? 'permanent'
                : v.reason.includes('temporar') ? 'temporary'
                : 'banned');
        return withDiagnostic(result(normalized.e164, 'banned', true, false, {
            banType,
            banStatus: details?.status || null,
            violationType: v.violationType,
            violationReason: body?.violation_reason || body?.violationReason || null,
            canAppeal: Boolean(v.appealToken) && String(banType).toLowerCase() !== 'permanent',
            appealToken: v.appealToken,
            banTime: toIso(details?.ban_time),
            banTimestamp: details?.ban_time ?? null,
            appealCreatedAt: toIso(details?.appeal_creation_time),
            appealStatus: details?.appeal_status || details?.status || null
        }), diagnostic);
    }

    // ── Request itself was malformed: we learned NOTHING about this number.
    // Never report 'active' here (this is what the old body.login fallback did).
    if (v.reason === 'bad_param') {
        const invalidNational = v.param === 'in';
        const out = result(normalized.e164, invalidNational ? 'invalid_number' : 'error', false, false, {
            error: invalidNational
                ? 'WhatsApp rejected the national number (wrong length for this country code)'
                : `WhatsApp rejected request param "${v.param || 'unknown'}" (${v.failureReason || 'bad_format'})`,
            param: v.param || null
        });
        return withDiagnostic(out, diagnostic);
    }

    if (v.reason === 'format_wrong' || /invalid.?number|bad.?format/.test(v.reason)) {
        return withDiagnostic(result(normalized.e164, 'invalid_number'), diagnostic);
    }

    // Device/IP-level block without an appeal token (not an account ban)
    if (/blocked|official/.test(v.reason)) {
        return withDiagnostic(result(normalized.e164, 'blocked', false, true), diagnostic);
    }

    // ── Well-formed but not on WhatsApp: reason=incorrect together with the registration
    // precheck body (sms/voice/email eligibility). The old code called this 'active'.
    if (/not.?registered|does.?not.?exist|unregistered|incorrect|not.?found|no.?routes/.test(v.reason)) {
        const out = result(normalized.e164, 'not_registered');
        if (isRegistrationPrecheck(body)) out.serviceData = extractServiceData(body);
        return withDiagnostic(out, diagnostic);
    }

    if (v.statusField === 'ok') {
        return withDiagnostic(result(normalized.e164, 'active'), diagnostic);
    }

    if (isRegistrationPrecheck(body) && !v.reason) {
        const out = result(normalized.e164, 'active');
        out.serviceData = extractServiceData(body);
        return withDiagnostic(out, diagnostic);
    }

    if (response.ok && parsed && (!v.reason || /^(ok|sent|active|registered|exists|exist)$/.test(v.reason))) {
        return withDiagnostic(result(normalized.e164, 'active'), diagnostic);
    }

    // Honest failure instead of a guess
    return withDiagnostic(result(normalized.e164, 'unknown', false, false, {
        reason: v.reason || null,
        status: v.statusField || null,
        httpStatus: response.status
    }), diagnostic);
};
