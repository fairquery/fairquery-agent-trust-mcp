/**
 * Asia national-ID checks for the free local scanner.
 * Checksums follow the published scheme. Schemes with no checksum use structure only.
 * Samples in tests are synthetic. This module does not call a network.
 */

/** Types that are national IDs. Mask like an SSN and treat as high risk. */
export const ASIA_NATIONAL_ID_TYPES = [
    'IN_AADHAAR',
    'IN_PAN',
    'IN_GSTIN',
    'KR_RRN',
    'JP_MY_NUMBER',
    'SG_NRIC',
    'VN_CCCD',
    'TW_NATIONAL_ID',
    'CN_RESIDENT_ID',
] as const;

export type AsiaNationalIdType = (typeof ASIA_NATIONAL_ID_TYPES)[number];

// Verhoeff multiplication and permutation tables (UIDAI Aadhaar).
const VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

/** True when `digits` (check digit included) satisfies the Verhoeff checksum. */
export function verhoeff(digits: string): boolean {
    let c = 0;
    for (let i = 0; i < digits.length; i++) {
        const d = digits.charCodeAt(digits.length - 1 - i) - 48;
        if (d < 0 || d > 9) return false;
        c = VERHOEFF_D[c][VERHOEFF_P[i % 8][d]];
    }
    return c === 0;
}

function isRealDate(year: number, month: number, day: number): boolean {
    if (month < 1 || month > 12 || day < 1 || day > 31) return false;
    const dt = new Date(Date.UTC(year, month - 1, day));
    return dt.getUTCFullYear() === year && dt.getUTCMonth() === month - 1 && dt.getUTCDate() === day;
}

function isFutureUtc(year: number, month: number, day: number): boolean {
    const now = new Date();
    const y = now.getUTCFullYear();
    const m = now.getUTCMonth() + 1;
    const d = now.getUTCDate();
    return year > y || (year === y && (month > m || (month === m && day > d)));
}

/** 12 digits, or groups of four separated by spaces or hyphens. */
function twelve(raw: string): string | null {
    if (/^\d{12}$/.test(raw)) return raw;
    if (/^\d{4} \d{4} \d{4}$/.test(raw)) return raw.replace(/ /g, '');
    if (/^\d{4}-\d{4}-\d{4}$/.test(raw)) return raw.replace(/-/g, '');
    return null;
}

/** India Aadhaar: 12 digits, first digit 2-9, Verhoeff check. */
export function isAadhaar(raw: string): boolean {
    const d = twelve(raw);
    if (!d || !/^[2-9]\d{11}$/.test(d)) return false;
    if (/^(\d)\1{11}$/.test(d)) return false;
    return verhoeff(d);
}

/** 4th character is the holder type. PAN has no checksum. */
const PAN_HOLDER = new Set('ABCFGHLJPT');

/** India PAN: five letters, four digits, one letter. */
export function isPan(raw: string): boolean {
    const s = raw.toUpperCase();
    return /^[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]$/.test(s) && PAN_HOLDER.has(s[3]);
}

const GST_ALPHABET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const GST_STATES = new Set<string>([
    ...Array.from({ length: 38 }, (_, i) => String(i + 1).padStart(2, '0')),
    '97',
    '99',
]);

/** Mod-36 check character for the first 14 characters of a GSTIN. */
export function gstinCheckChar(body14: string): string {
    if (body14.length !== 14) return '';
    let sum = 0;
    for (let i = 0; i < 14; i++) {
        const code = GST_ALPHABET.indexOf(body14[i]);
        if (code < 0) return '';
        const product = code * ((i % 2) + 1);
        sum += Math.floor(product / 36) + (product % 36);
    }
    return GST_ALPHABET[(36 - (sum % 36)) % 36];
}

/**
 * India GSTIN: state (01-38, 97, 99) + PAN + entity code + Z + mod-36 check.
 * Weights alternate 1, 2 from the left; each product is folded by 36.
 */
export function isGstin(raw: string): boolean {
    const s = raw.toUpperCase();
    if (!/^\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]$/.test(s)) return false;
    if (!GST_STATES.has(s.slice(0, 2))) return false;
    if (!PAN_HOLDER.has(s[5])) return false;
    return s[14] === gstinCheckChar(s.slice(0, 14));
}

/**
 * Korea resident registration number.
 * Check digit = (11 - (weighted sum mod 11)) mod 10, weights 2..9,2..5 on the first 12 digits.
 * The 7th digit selects the century. A real calendar date is required.
 * Numbers issued after the October 2020 randomisation have no check digit and do not match.
 */
export function isKoreanRrn(raw: string): boolean {
    let d: string | null = null;
    if (/^\d{13}$/.test(raw)) d = raw;
    else if (/^\d{6}-\d{7}$/.test(raw) || /^\d{6} \d{7}$/.test(raw)) d = raw.replace(/[ -]/g, '');
    if (!d) return false;
    const weights = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5];
    let sum = 0;
    for (let i = 0; i < 12; i++) sum += (d.charCodeAt(i) - 48) * weights[i];
    const check = (11 - (sum % 11)) % 10;
    if (d.charCodeAt(12) - 48 !== check) return false;
    const gender = d.charCodeAt(6) - 48;
    const century = gender === 9 || gender === 0 ? 1800
        : gender === 1 || gender === 2 || gender === 5 || gender === 6 ? 1900
        : gender === 3 || gender === 4 || gender === 7 || gender === 8 ? 2000
        : 0;
    if (!century) return false;
    const year = century + Number(d.slice(0, 2));
    const month = Number(d.slice(2, 4));
    const day = Number(d.slice(4, 6));
    if (!isRealDate(year, month, day) || isFutureUtc(year, month, day)) return false;
    return true;
}

/**
 * Japan My Number (individual number), 12 digits.
 * The check digit is defined by the Ministry of Internal Affairs ordinance:
 * number the 11-digit body from the right, weight n+1 for n=1..6 and n-5 for n=7..11,
 * then 0 when the sum mod 11 is 0 or 1, otherwise 11 minus that remainder.
 */
export function isMyNumber(raw: string): boolean {
    const d = twelve(raw);
    if (!d) return false;
    const weights = [6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2];
    let sum = 0;
    for (let i = 0; i < 11; i++) sum += (d.charCodeAt(i) - 48) * weights[i];
    const mod = sum % 11;
    const check = mod <= 1 ? 0 : 11 - mod;
    return d.charCodeAt(11) - 48 === check;
}

const NRIC_ST = 'JZIHGFEDCBA';
const NRIC_FG = 'XWUTRQPNMLK';
const NRIC_M = 'KLJNPQRTUWX';

/**
 * Singapore NRIC / FIN. Prefix S, T, F, G or M.
 * Digits are weighted 2,7,6,5,4,3,2. T and G add 4 before mod 11; M adds 3,
 * then the remainder is taken as 10 minus that residue. The letter comes from
 * the prefix table (S/T, F/G, or M).
 */
export function isSingaporeNric(raw: string): boolean {
    const s = raw.toUpperCase();
    if (!/^[STFGM]\d{7}[A-Z]$/.test(s)) return false;
    const weights = [2, 7, 6, 5, 4, 3, 2];
    let sum = 0;
    for (let i = 0; i < 7; i++) sum += (s.charCodeAt(i + 1) - 48) * weights[i];
    const prefix = s[0];
    const offset = prefix === 'T' || prefix === 'G' ? 4 : prefix === 'M' ? 3 : 0;
    let rem = (sum + offset) % 11;
    if (prefix === 'M') rem = 10 - rem;
    const table = prefix === 'S' || prefix === 'T' ? NRIC_ST : prefix === 'M' ? NRIC_M : NRIC_FG;
    return s[8] === table[rem];
}

/**
 * Birth-registration province codes on the 12-digit citizen ID.
 * Circular 07/2016/TT-BCA appendix 1. Still the prefix on cards after the 2025 mergers.
 */
const VN_CCCD_PROVINCES = new Set(
    '001 002 004 006 008 010 011 012 014 015 017 019 020 022 024 025 026 027 030 031 033 034 035 036 037 038 040 042 044 045 046 048 049 051 052 054 056 058 060 062 064 066 067 068 070 072 074 075 077 079 080 082 083 084 086 087 089 091 092 093 094 095 096'.split(' '),
);

/**
 * Vietnam CCCD / personal identification number. The scheme has no checksum.
 * Province code, century/gender digit 0-3 (20th/21st century), birth year not in the future,
 * serial not 000000. A number that is also a valid Japan My Number is left to that detector.
 */
export function isVietnamCccd(raw: string): boolean {
    let d: string | null = null;
    if (/^\d{12}$/.test(raw)) d = raw;
    else if (/^\d{3} \d{3} \d{6}$/.test(raw)) d = raw.replace(/ /g, '');
    if (!d || !VN_CCCD_PROVINCES.has(d.slice(0, 3))) return false;
    if (d.slice(6) === '000000') return false;
    const centuryGender = d.charCodeAt(3) - 48;
    if (centuryGender > 3) return false;
    const year = (centuryGender <= 1 ? 1900 : 2000) + Number(d.slice(4, 6));
    if (year > new Date().getUTCFullYear()) return false;
    if (isMyNumber(d)) return false;
    return true;
}

const TW_LETTER: Record<string, number> = {
    A: 10, B: 11, C: 12, D: 13, E: 14, F: 15, G: 16, H: 17, I: 34,
    J: 18, K: 19, L: 20, M: 21, N: 22, O: 35, P: 23, Q: 24, R: 25,
    S: 26, T: 27, U: 28, V: 29, W: 32, X: 30, Y: 31, Z: 33,
};
/** Second character: 1/2 citizen, 8/9 older resident codes, A-D = 0-3 on the new unified number. */
const TW_SECOND: Record<string, number> = { '1': 1, '2': 2, '8': 8, '9': 9, A: 0, B: 1, C: 2, D: 3 };

/**
 * Taiwan national ID. Area letter expands to two digits (tens weight 1, units weight 9).
 * The remaining characters are weighted 8,7,6,5,4,3,2,1,1. The total is divisible by 10.
 */
export function isTaiwanNationalId(raw: string): boolean {
    const s = raw.toUpperCase();
    if (!/^[A-Z][1289ABCD]\d{8}$/.test(s)) return false;
    const area = TW_LETTER[s[0]];
    const second = TW_SECOND[s[1]];
    if (area === undefined || second === undefined) return false;
    const nums = [Math.floor(area / 10), area % 10, second];
    for (let i = 2; i < 10; i++) nums.push(s.charCodeAt(i) - 48);
    const weights = [1, 9, 8, 7, 6, 5, 4, 3, 2, 1, 1];
    let sum = 0;
    for (let i = 0; i < 11; i++) sum += nums[i] * weights[i];
    return sum % 10 === 0;
}

/** First two digits of a resident ID: GB/T 2260 province, plus HK/MO/TW residence-permit prefixes. */
const CN_PROVINCES = new Set(
    '11 12 13 14 15 21 22 23 31 32 33 34 35 36 37 41 42 43 44 45 46 50 51 52 53 54 61 62 63 64 65 71 81 82'.split(' '),
);
/** ISO 7064 mod 11-2 check characters, indexed by the weighted sum mod 11. */
const CN_CHECK = '10X98765432';

/**
 * China resident ID, 18 characters. Province code, real birth date (YYYYMMDD),
 * ISO 7064 mod 11-2 check (last character may be X).
 */
export function isChinaResidentId(raw: string): boolean {
    const s = raw.toUpperCase();
    if (!/^\d{17}[\dX]$/.test(s)) return false;
    if (!CN_PROVINCES.has(s.slice(0, 2))) return false;
    const year = Number(s.slice(6, 10));
    const month = Number(s.slice(10, 12));
    const day = Number(s.slice(12, 14));
    if (year < 1900 || year > 2099 || !isRealDate(year, month, day) || isFutureUtc(year, month, day)) return false;
    const weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    let sum = 0;
    for (let i = 0; i < 17; i++) sum += (s.charCodeAt(i) - 48) * weights[i];
    return s[17] === CN_CHECK[sum % 11];
}
