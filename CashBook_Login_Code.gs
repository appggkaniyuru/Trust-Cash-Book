/************************************************************
 * TRUST CASH BOOK - LOGIN BACKEND (LOGIN PAGE 1)
 * Login method: Registered Gmail ID + Cash Book Password
 * No Google Sign-in and no Gmail password.
 *
 * REQUIRED SCRIPT PROPERTY:
 * AUTH_PEPPER = long random secret value (keep private)
 *
 * tblAuth columns (row 1):
 * UserID | UserName (registered Gmail ID) | PasswordSalt | PasswordHash | Role | IsActive | CreatedAt
 *
 * PasswordHash formula:
 * Base64(SHA-256(AUTH_PEPPER|PasswordSalt|Password))
 ************************************************************/

const AUTH_CONFIG = {
  SPREADSHEET_ID: "18hnQQmPfUvvGOLUKZd8E7B4xr3Pw4JYvTCKEvrjL-3g",
  AUTH_SHEET: "tblAuth",
  SESSION_SECONDS: 14400,
  HEADERS: [
    "UserID",
    "UserName",
    "PasswordSalt",
    "PasswordHash",
    "Role",
    "IsActive",
    "CreatedAt"
  ]
};

function doGet() {
  return HtmlService.createHtmlOutputFromFile("index")
    .setTitle("Trust Cash Book Login")
    .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.ALLOWALL);
}

function getAuthPepper_() {
  const pepper = PropertiesService.getScriptProperties()
    .getProperty("AUTH_PEPPER");
  if (!pepper || pepper.length < 32) {
    throw new Error("AUTH_PEPPER Script Property ಹೊಂದಿಸಿಲ್ಲ ಅಥವಾ ಸಾಕಷ್ಟು ಉದ್ದವಿಲ್ಲ.");
  }
  return pepper;
}

function getAuthSheet_() {
  const ss = SpreadsheetApp.openById(AUTH_CONFIG.SPREADSHEET_ID);
  const sh = ss.getSheetByName(AUTH_CONFIG.AUTH_SHEET);
  if (!sh) throw new Error("tblAuth Sheet ಕಂಡುಬಂದಿಲ್ಲ.");

  const headers = sh.getRange(1, 1, 1, AUTH_CONFIG.HEADERS.length)
    .getDisplayValues()[0]
    .map(v => String(v).trim());

  if (JSON.stringify(headers) !== JSON.stringify(AUTH_CONFIG.HEADERS)) {
    throw new Error(
      "tblAuth ಶೀಟ್‌ನ Header ಸರಿಯಾಗಿಲ್ಲ. ಅಗತ್ಯ ಕ್ರಮ: " +
      AUTH_CONFIG.HEADERS.join(", ")
    );
  }
  return sh;
}

function sha256Base64_(value) {
  const bytes = Utilities.computeDigest(
    Utilities.DigestAlgorithm.SHA_256,
    String(value),
    Utilities.Charset.UTF_8
  );
  return Utilities.base64Encode(bytes);
}

function constantTimeEquals_(a, b) {
  a = String(a || "");
  b = String(b || "");
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Called by the login page.
 * Registered Gmail ID is matched against the existing UserName column in tblAuth.
 */
function loginCashBook(gmailId, password) {
  try {
    gmailId = String(gmailId || "").trim().toLowerCase();
    password = String(password || "");

    if (!gmailId || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(gmailId)) {
      throw new Error("ಸರಿಯಾದ Gmail ID ನಮೂದಿಸಿ.");
    }
    if (!password) throw new Error("Cash Book Password ನಮೂದಿಸಿ.");
    if (password.length > 256) throw new Error("Password ಉದ್ದ ಮಿತಿಯನ್ನು ಮೀರಿದೆ.");

    const pepper = getAuthPepper_();
    const sh = getAuthSheet_();
    const lastRow = sh.getLastRow();
    if (lastRow < 2) throw new Error("ನೋಂದಾಯಿತ ಬಳಕೆದಾರರ ದಾಖಲೆಗಳಿಲ್ಲ.");

    const rows = sh.getRange(2, 1, lastRow - 1, 7).getValues();
    const user = rows.find(r =>
      String(r[1] || "").trim().toLowerCase() === gmailId
    );

    // Same generic error for unknown Gmail ID and wrong password.
    if (!user) throw new Error("Gmail ID ಅಥವಾ Password ತಪ್ಪಾಗಿದೆ.");

    const active = user[5] === true ||
      String(user[5]).trim().toUpperCase() === "TRUE" ||
      String(user[5]).trim() === "1";
    if (!active) throw new Error("ಈ ಬಳಕೆದಾರರ ಪ್ರವೇಶ ನಿಷ್ಕ್ರಿಯವಾಗಿದೆ.");

    const salt = String(user[2] || "");
    const savedHash = String(user[3] || "");
    if (!salt || !savedHash) {
      throw new Error("ಈ ಬಳಕೆದಾರರ Password Security ವಿವರಗಳು ಅಪೂರ್ಣವಾಗಿವೆ.");
    }

    const computedHash = sha256Base64_(pepper + "|" + salt + "|" + password);
    if (!constantTimeEquals_(computedHash, savedHash)) {
      throw new Error("Gmail ID ಅಥವಾ Password ತಪ್ಪಾಗಿದೆ.");
    }

    const token = Utilities.getUuid() + Utilities.getUuid();
    const session = {
      userId: String(user[0]),
      gmailId: gmailId,
      role: String(user[4] || "USER").toUpperCase(),
      loginAt: new Date().toISOString()
    };
    const tokenHash = sha256Base64_(token);
    CacheService.getScriptCache().put(
      "CB_SESSION_" + tokenHash,
      JSON.stringify(session),
      AUTH_CONFIG.SESSION_SECONDS
    );

    return {
      ok: true,
      message: "Login ಯಶಸ್ವಿಯಾಗಿದೆ.",
      token: token,
      gmailId: gmailId,
      role: session.role,
      expiresIn: AUTH_CONFIG.SESSION_SECONDS
    };
  } catch (err) {
    return {
      ok: false,
      message: err && err.message ? err.message : "Login ವಿಫಲವಾಗಿದೆ."
    };
  }
}

function validateCashBookSession(token) {
  if (!token) return { ok: false, message: "ಮತ್ತೆ Login ಮಾಡಿ." };
  const key = "CB_SESSION_" + sha256Base64_(String(token));
  const value = CacheService.getScriptCache().get(key);
  if (!value) {
    return { ok: false, message: "Session ಅವಧಿ ಮುಗಿದಿದೆ. ಮತ್ತೆ Login ಮಾಡಿ." };
  }
  return { ok: true, user: JSON.parse(value) };
}

function logoutCashBook(token) {
  if (token) {
    const key = "CB_SESSION_" + sha256Base64_(String(token));
    CacheService.getScriptCache().remove(key);
  }
  return { ok: true, message: "Logout ಯಶಸ್ವಿಯಾಗಿದೆ." };
}

/**
 * Admin utility: creates the tblAuth header row if the sheet is empty.
 * It does NOT create users or passwords.
 */
function setupAuthSheetHeaders() {
  const ss = SpreadsheetApp.openById(AUTH_CONFIG.SPREADSHEET_ID);
  let sh = ss.getSheetByName(AUTH_CONFIG.AUTH_SHEET);
  if (!sh) sh = ss.insertSheet(AUTH_CONFIG.AUTH_SHEET);

  if (sh.getLastRow() === 0) {
    sh.getRange(1, 1, 1, AUTH_CONFIG.HEADERS.length)
      .setValues([AUTH_CONFIG.HEADERS]);
    sh.setFrozenRows(1);
    return "tblAuth Header ರಚಿಸಲಾಗಿದೆ. ಈಗ Admin ಬಳಕೆದಾರರ ದಾಖಲೆಯನ್ನು ಸುರಕ್ಷಿತವಾಗಿ ಸೇರಿಸಿ.";
  }

  const current = sh.getRange(1, 1, 1, Math.max(sh.getLastColumn(), 1))
    .getDisplayValues()[0].map(v => String(v).trim());
  if (JSON.stringify(current.slice(0, 7)) !== JSON.stringify(AUTH_CONFIG.HEADERS)) {
    throw new Error(
      "ಈಗಿರುವ tblAuth Header ಬೇರೆ ರೀತಿಯಲ್ಲಿದೆ. ಡೇಟಾ ಕಳೆದುಕೊಳ್ಳದಂತೆ ಸ್ವಯಂಚಾಲಿತವಾಗಿ ಬದಲಾಯಿಸಿಲ್ಲ."
    );
  }
  return "tblAuth Header ಸರಿಯಾಗಿದೆ.";
}

/**
 * Admin utility to generate a salted password hash.
 * Run from Apps Script editor. Do not expose this function publicly.
 * Example: createPasswordRecord_("admin@example.com", "StrongPassword", "ADMIN")
 */
function createPasswordRecord_(gmailId, plainPassword, role) {
  gmailId = String(gmailId || "").trim().toLowerCase();
  plainPassword = String(plainPassword || "");
  if (!gmailId || !plainPassword) throw new Error("Gmail ID ಮತ್ತು Password ಅಗತ್ಯ.");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(gmailId)) throw new Error("Gmail ID ಸರಿಯಾಗಿಲ್ಲ.");
  if (plainPassword.length < 10) throw new Error("ಕನಿಷ್ಠ 10 ಅಕ್ಷರಗಳ Password ಬಳಸಿ.");

  const sh = getAuthSheet_();
  const exists = sh.getLastRow() >= 2 &&
    sh.getRange(2, 2, sh.getLastRow() - 1, 1)
      .getDisplayValues().flat()
      .some(v => String(v).trim().toLowerCase() === gmailId);
  if (exists) throw new Error("ಈ Gmail ID ಈಗಾಗಲೇ ನೋಂದಾಯಿಸಲಾಗಿದೆ.");

  const salt = Utilities.getUuid() + Utilities.getUuid();
  const hash = sha256Base64_(getAuthPepper_() + "|" + salt + "|" + plainPassword);
  const nextId = sh.getLastRow();
  sh.appendRow([
    nextId,
    gmailId,
    salt,
    hash,
    String(role || "USER").toUpperCase(),
    true,
    new Date()
  ]);
  return "ಬಳಕೆದಾರರ ದಾಖಲೆ ಸೇರಿಸಲಾಗಿದೆ: " + gmailId;
}

/** Safe diagnostic: no password/hash/pepper/token values are returned. */
function testCashBookLoginSetup() {
  getAuthPepper_();
  const sh = getAuthSheet_();
  return {
    spreadsheet: "Accessible",
    authSheet: sh.getName(),
    registeredUsers: Math.max(0, sh.getLastRow() - 1),
    sessionSeconds: AUTH_CONFIG.SESSION_SECONDS
  };
}
