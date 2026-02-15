import { classOneStudents, classTwoStudents } from "./roster";

const DEFAULT_PASSWORD = "333";
const TOKEN_TTL_SECONDS = 7 * 24 * 60 * 60;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS, HEAD",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json; charset=utf-8" },
  });
}

function getBearerToken(request) {
  const header = request.headers.get("Authorization") || "";
  if (!header) return "";
  const [type, token] = header.split(" ");
  if (type !== "Bearer" || !token) return "";
  return token.trim();
}

function base64UrlEncode(bytes) {
  const data = bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : bytes;
  let binary = "";
  for (let i = 0; i < data.length; i += 1) {
    binary += String.fromCharCode(data[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlEncodeString(value) {
  return base64UrlEncode(encoder.encode(value));
}

function base64UrlDecodeToBytes(value) {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/");
  const pad = "=".repeat((4 - (padded.length % 4)) % 4);
  const binary = atob(padded + pad);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function hmacSign(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
  return new Uint8Array(signature);
}

async function hashPassword(password) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(password));
  return Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

async function signToken(env, payload) {
  if (!env.AUTH_TOKEN_SECRET) {
    throw new Error("Missing AUTH_TOKEN_SECRET");
  }
  const payloadJson = JSON.stringify(payload);
  const payloadB64 = base64UrlEncodeString(payloadJson);
  const signature = await hmacSign(env.AUTH_TOKEN_SECRET, payloadB64);
  const signatureB64 = base64UrlEncode(signature);
  return `${payloadB64}.${signatureB64}`;
}

async function verifyToken(env, token) {
  if (!env.AUTH_TOKEN_SECRET || !token) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [payloadB64, signatureB64] = parts;
  let payload;
  try {
    const payloadBytes = base64UrlDecodeToBytes(payloadB64);
    payload = JSON.parse(decoder.decode(payloadBytes));
  } catch {
    return null;
  }

  const expectedSig = await hmacSign(env.AUTH_TOKEN_SECRET, payloadB64);
  const expectedB64 = base64UrlEncode(expectedSig);
  if (expectedB64 !== signatureB64) return null;

  const now = Math.floor(Date.now() / 1000);
  if (!payload || typeof payload.exp !== "number" || payload.exp < now) {
    return null;
  }

  if (payload.role !== "teacher" && payload.role !== "student") return null;
  if (payload.role === "student") {
    const studentId =
      payload.studentId || payload.id || payload.student_id || payload.sub;
    if (!studentId) return null;
    return { ...payload, studentId };
  }

  return payload;
}

async function verifyTokenAllowMissingStudentId(env, token) {
  if (!env.AUTH_TOKEN_SECRET || !token) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [payloadB64, signatureB64] = parts;
  let payload;
  try {
    const payloadBytes = base64UrlDecodeToBytes(payloadB64);
    payload = JSON.parse(decoder.decode(payloadBytes));
  } catch {
    return null;
  }

  const expectedSig = await hmacSign(env.AUTH_TOKEN_SECRET, payloadB64);
  const expectedB64 = base64UrlEncode(expectedSig);
  if (expectedB64 !== signatureB64) return null;

  const now = Math.floor(Date.now() / 1000);
  if (!payload || typeof payload.exp !== "number" || payload.exp < now) {
    return null;
  }

  if (payload.role !== "teacher" && payload.role !== "student") return null;
  if (payload.role === "student") {
    const studentId =
      payload.studentId || payload.id || payload.student_id || payload.sub;
    if (!studentId) return payload;
    return { ...payload, studentId };
  }

  return payload;
}

async function ensureAnnouncementTables(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS announcements (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL, target_type TEXT NOT NULL, target_class TEXT NULL, created_at TEXT NOT NULL)"
  ).run();
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS announcement_recipients (announcement_id INTEGER NOT NULL, student_id TEXT NOT NULL, student_name TEXT NOT NULL, student_class TEXT NOT NULL)"
  ).run();
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS announcement_files (id INTEGER PRIMARY KEY AUTOINCREMENT, announcement_id INTEGER NOT NULL, filename TEXT NOT NULL, key TEXT NOT NULL, content_type TEXT NULL, created_at TEXT NOT NULL)"
  ).run();
}

async function ensureAuthTables(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS students (id TEXT PRIMARY KEY, name TEXT NOT NULL, class TEXT NOT NULL, password_hash TEXT NOT NULL, avatar TEXT NULL, updated_at TEXT NOT NULL)"
  ).run();
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS teacher_accounts (id TEXT PRIMARY KEY, password_hash TEXT NOT NULL, avatar TEXT NULL, updated_at TEXT NOT NULL)"
  ).run();
}

async function ensureRoster(env) {
  const defaultHash = await hashPassword(DEFAULT_PASSWORD);
  const now = new Date().toISOString();

  const teacherRow = await env.DB.prepare(
    "SELECT id FROM teacher_accounts WHERE id = ?"
  )
    .bind("teacher")
    .first();
  if (!teacherRow) {
    await env.DB.prepare(
      "INSERT INTO teacher_accounts (id, password_hash, avatar, updated_at) VALUES (?, ?, NULL, ?)"
    )
      .bind("teacher", defaultHash, now)
      .run();
  }

  const roster = [...classOneStudents, ...classTwoStudents];
  if (roster.length === 0) return;

  const statements = roster.map((student) =>
    env.DB.prepare(
      "INSERT OR IGNORE INTO students (id, name, class, password_hash, avatar, updated_at) VALUES (?, ?, ?, ?, NULL, ?)"
    ).bind(student.id, student.name, student.class, defaultHash, now)
  );

  if (statements.length > 0) {
    await env.DB.batch(statements);
  }
}

async function hasColumn(env, tableName, columnName) {
  try {
    const { results } = await env.DB.prepare(`PRAGMA table_info(${tableName})`).all();
    return (results || []).some((row) => row.name === columnName);
  } catch {
    return false;
  }
}

async function ensureColumn(env, tableName, columnName, columnType) {
  const exists = await hasColumn(env, tableName, columnName);
  if (exists) return true;
  try {
    await env.DB.prepare(
      `ALTER TABLE ${tableName} ADD COLUMN ${columnName} ${columnType}`
    ).run();
  } catch {
    // Ignore if the column was added concurrently.
  }
  return hasColumn(env, tableName, columnName);
}

async function getStudent(env, studentId) {
  return env.DB.prepare(
    "SELECT id, name, class, avatar, password_hash FROM students WHERE id = ?"
  )
    .bind(studentId)
    .first();
}

async function getStudentBasic(env, studentId) {
  return env.DB.prepare("SELECT id, name, class FROM students WHERE id = ?")
    .bind(studentId)
    .first();
}

async function getStudentByNameClass(env, studentName, studentClass) {
  return env.DB.prepare("SELECT id, name, class, avatar, password_hash FROM students WHERE name = ? AND class = ?")
    .bind(studentName, studentClass)
    .first();
}

async function getTeacher(env) {
  return env.DB.prepare(
    "SELECT id, avatar, password_hash FROM teacher_accounts WHERE id = ?"
  )
    .bind("teacher")
    .first();
}

async function authenticate(request, env) {
  const token = getBearerToken(request);
  if (!token) return null;
  return verifyToken(env, token);
}

function toProfile(role, account) {
  if (role === "teacher") {
    return {
      role,
      id: "teacher",
      avatar: account?.avatar || null,
    };
  }
  return {
    role,
    id: account.id,
    name: account.name,
    class: account.class,
    avatar: account.avatar || null,
  };
}

function buildContentDisposition(filename) {
  const safe = (filename || "file").replace(/\"/g, "").replace(/\r|\n/g, "");
  const encoded = encodeURIComponent(filename || "file");
  return `attachment; filename="${safe}"; filename*=UTF-8''${encoded}`;
}

function inferImageExtension(file) {
  const name = file?.name || "";
  const match = name.match(/\.([a-zA-Z0-9]+)$/);
  if (match) {
    return `.${match[1].toLowerCase()}`;
  }
  const type = file?.type || "";
  if (type === "image/jpeg") return ".jpg";
  if (type === "image/png") return ".png";
  if (type === "image/webp") return ".webp";
  if (type === "image/gif") return ".gif";
  if (type === "image/svg+xml") return ".svg";
  return ".png";
}

function decodeMaybe(value) {
  if (typeof value !== "string") return "";
  if (!value.includes("%")) return value;
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function resolveDisplayStudent(student, filename) {
  const studentRaw = typeof student === "string" ? student : "";
  const normalized = studentRaw.trim().toLowerCase();
  const missing =
    !normalized ||
    normalized === "???" ||
    normalized === "()" ||
    normalized === "unknown";
  if (!missing) return studentRaw;

  const nameSource = decodeMaybe(typeof filename === "string" ? filename : "");
  if (!nameSource) return studentRaw;
  const parts = nameSource.split("-");
  if (parts.length >= 3 && parts[0] === "homework") {
    const candidate = parts[1].trim();
    return candidate || studentRaw;
  }
  if (parts.length >= 2) {
    const candidate = parts[1].trim();
    return candidate || studentRaw;
  }
  return studentRaw;
}

async function ensureTravelJournalTables(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS travel_journal_entries (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NULL, source_type TEXT NOT NULL, transcript TEXT NOT NULL, raw_text TEXT NULL, created_at TEXT NOT NULL)"
  ).run();
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS travel_journal_categories (id INTEGER PRIMARY KEY AUTOINCREMENT, entry_id INTEGER NOT NULL, category TEXT NOT NULL, detail TEXT NOT NULL)"
  ).run();
}

async function transcribeAudioIfPossible(env, audioFile) {
  if (!audioFile || typeof audioFile === "string") {
    return { transcript: "", usedAI: false };
  }

  if (!env.AI || typeof env.AI.run !== "function") {
    return {
      transcript: "",
      usedAI: false,
      error: "AI binding is not configured for audio transcription",
    };
  }

  const audioBytes = new Uint8Array(await audioFile.arrayBuffer());
  const result = await env.AI.run("@cf/openai/whisper", {
    audio: [...audioBytes],
  });
  const transcript = typeof result?.text === "string" ? result.text.trim() : "";
  return { transcript, usedAI: true };
}

function categorizeTranscript(transcript) {
  const keywordGroups = [
    { category: "transport", keywords: ["taxi", "bus", "train", "flight", "airport", "metro", "ride"] },
    { category: "food", keywords: ["eat", "restaurant", "breakfast", "lunch", "dinner", "coffee", "snack"] },
    { category: "lodging", keywords: ["hotel", "check in", "check-in", "hostel", "bnb", "room"] },
    { category: "activities", keywords: ["visit", "walk", "museum", "beach", "hike", "tour", "shopping"] },
    { category: "people", keywords: ["met", "friend", "guide", "family", "locals"] },
    { category: "expenses", keywords: ["paid", "cost", "spent", "budget", "ticket"] },
    { category: "weather", keywords: ["rain", "sunny", "cloudy", "windy", "weather", "hot", "cold"] },
  ];

  const lines = transcript
    .split(/\n|[.!?。！？]/)
    .map((line) => line.trim())
    .filter(Boolean);

  const items = [];
  for (const line of lines) {
    const lowered = line.toLowerCase();
    const matched = keywordGroups.find((group) =>
      group.keywords.some((kw) => lowered.includes(kw))
    );
    items.push({
      category: matched ? matched.category : "notes",
      detail: line,
    });
  }

  return items;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const publicBase = "https://api.daydayup111.com/files";
    const avatarBase = "https://api.daydayup111.com/avatars";

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 200, headers: corsHeaders });
    }

    await ensureAuthTables(env);
    await ensureRoster(env);

    if (request.method === "GET" && url.pathname === "/student/public-profiles") {
      try {
        const className = url.searchParams.get("class");
        if (!className) {
          return json({ error: "Missing class" }, 400);
        }

        const { results } = await env.DB.prepare(
          "SELECT id, avatar FROM students WHERE class = ? ORDER BY LENGTH(id), id"
        )
          .bind(className)
          .all();

        const profiles = (results || []).map((row) => ({
          id: row.id,
          avatar: row.avatar || null,
        }));

        return json(profiles, 200);
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (
      request.method === "POST" &&
      (url.pathname === "/auth/login" || url.pathname === "/login")
    ) {
      try {
        const body = await request.json();
        const role = body?.role;
        const password = body?.password;

        if (!role || typeof password !== "string") {
          return json({ error: "Unauthorized" }, 401);
        }

        if (role === "teacher") {
          const account = await getTeacher(env);
          if (!account) return json({ error: "Unauthorized" }, 401);
          const hash = await hashPassword(password);
          if (hash !== account.password_hash) {
            return json({ error: "Unauthorized" }, 401);
          }

          const now = Math.floor(Date.now() / 1000);
          const token = await signToken(env, {
            role: "teacher",
            iat: now,
            exp: now + TOKEN_TTL_SECONDS,
          });

          return json({ success: true, token, profile: toProfile("teacher", account) });
        }

        if (role === "student") {
          const studentIdRaw =
            typeof body?.studentId === "string" ? body.studentId.trim() : "";
          if (!studentIdRaw) {
            return json({ error: "Student not found" }, 401);
          }
          const student = await getStudent(env, studentIdRaw);
          if (!student) {
            return json({ error: "Student not found" }, 401);
          }

          const storedHash =
            typeof student.password_hash === "string"
              ? student.password_hash.trim()
              : "";
          if (!storedHash) {
            if (password !== DEFAULT_PASSWORD) {
              return json({ error: "Bad password" }, 401);
            }
            const defaultHash = await hashPassword(DEFAULT_PASSWORD);
            await env.DB.prepare(
              "UPDATE students SET password_hash = ?, updated_at = ? WHERE id = ?"
            )
              .bind(defaultHash, new Date().toISOString(), student.id)
              .run();
          } else {
            const hash = await hashPassword(password);
            if (hash !== storedHash) {
              return json({ error: "Bad password" }, 401);
            }
          }

          const now = Math.floor(Date.now() / 1000);
          const resolvedStudentId = student.id;
          const tokenPayload = {
            role: "student",
            sub: resolvedStudentId,
            studentId: resolvedStudentId,
            iat: now,
            exp: now + TOKEN_TTL_SECONDS,
          };
          const token = await signToken(env, tokenPayload);
          console.log("auth.login.student", {
            studentId: resolvedStudentId,
            name: student.name,
            class: student.class,
            subject: tokenPayload.sub,
          });

          return json({
            success: true,
            token,
            studentId: student.id,
            profile: toProfile("student", student),
          });
        }

        return json({ error: "Invalid role" }, 400);
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (request.method === "GET" && url.pathname === "/auth/me") {
      const auth = await authenticate(request, env);
      if (!auth) return json({ error: "Unauthorized" }, 401);

      if (auth.role === "teacher") {
        const account = await getTeacher(env);
        if (!account) return json({ error: "Unauthorized" }, 401);
        return json({ success: true, profile: toProfile("teacher", account) });
      }

      const student = await getStudent(env, auth.studentId);
      if (!student) return json({ error: "Unauthorized" }, 401);
      return json({
        success: true,
        studentId: student.id,
        profile: toProfile("student", student),
      });
    }

    if (request.method === "GET" && url.pathname === "/me") {
      const auth = await authenticate(request, env);
      if (!auth) return json({ error: "Unauthorized" }, 401);

      if (auth.role === "student") {
        const studentId =
          auth.studentId || auth.student_id || auth.id || auth.sub || null;
        if (!studentId) return json({ error: "Unauthorized" }, 401);
        const student = await getStudent(env, studentId);
        if (!student) return json({ error: "Unauthorized" }, 401);
        return json(
          {
            id: student.id,
            name: student.name,
            class: student.class,
            role: "student",
          },
          200
        );
      }

      return json({ id: "teacher", role: "teacher" }, 200);
    }

    if (request.method === "POST" && url.pathname === "/auth/change-password") {
      const auth = await authenticate(request, env);
      if (!auth) return json({ error: "Unauthorized" }, 401);

      try {
        const body = await request.json();
        const oldPassword = body?.oldPassword;
        const newPassword = body?.newPassword;

        if (typeof oldPassword !== "string" || typeof newPassword !== "string") {
          return json({ error: "Invalid request" }, 400);
        }

        const oldHash = await hashPassword(oldPassword);
        const newHash = await hashPassword(newPassword);
        const now = new Date().toISOString();

        if (auth.role === "teacher") {
          const account = await getTeacher(env);
          if (!account || account.password_hash !== oldHash) {
            return json({ error: "Unauthorized" }, 401);
          }
          await env.DB.prepare(
            "UPDATE teacher_accounts SET password_hash = ?, updated_at = ? WHERE id = ?"
          )
            .bind(newHash, now, "teacher")
            .run();
          return json({ success: true }, 200);
        }

        const student = await getStudent(env, auth.studentId);
        if (!student || student.password_hash !== oldHash) {
          return json({ error: "Unauthorized" }, 401);
        }
        await env.DB.prepare(
          "UPDATE students SET password_hash = ?, updated_at = ? WHERE id = ?"
        )
          .bind(newHash, now, student.id)
          .run();
        return json({ success: true }, 200);
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (request.method === "POST" && url.pathname === "/auth/update-profile") {
      const auth = await authenticate(request, env);
      if (!auth) return json({ error: "Unauthorized" }, 401);

      try {
        const contentType = request.headers.get("Content-Type") || "";
        let avatarValue = null;
        let avatarFile = null;

        if (contentType.includes("multipart/form-data")) {
          const form = await request.formData();
          const file = form.get("avatarFile");
          if (file && typeof file !== "string") {
            avatarFile = file;
          }
          const avatarField = form.get("avatar");
          if (avatarField !== null && typeof avatarField !== "string") {
            return json({ error: "Invalid request" }, 400);
          }
          avatarValue = typeof avatarField === "string" ? avatarField.trim() : null;
        } else {
          const body = await request.json();
          const avatarField = body?.avatar;
          if (avatarField !== null && avatarField !== undefined && typeof avatarField !== "string") {
            return json({ error: "Invalid request" }, 400);
          }
          avatarValue = typeof avatarField === "string" ? avatarField.trim() : null;
        }

        if (!avatarFile && avatarValue === null) {
          return json({ error: "Invalid request" }, 400);
        }

        let avatar = avatarValue;

        if (avatarFile) {
          const ext = inferImageExtension(avatarFile);
          const accountId = auth.role === "teacher" ? "teacher" : auth.studentId;
          const key = `avatars/${auth.role}/${accountId}-${Date.now()}${ext}`;
          const putOptions = avatarFile.type
            ? { httpMetadata: { contentType: avatarFile.type } }
            : undefined;
          await env.BUCKET.put(key, avatarFile.stream(), putOptions);
          avatar = `${avatarBase}/${encodeURIComponent(key)}`;
        }

        const now = new Date().toISOString();

        if (auth.role === "teacher") {
          await env.DB.prepare(
            "UPDATE teacher_accounts SET avatar = ?, updated_at = ? WHERE id = ?"
          )
            .bind(avatar || null, now, "teacher")
            .run();
          return json({ success: true, avatar: avatar || null, profile: { role: "teacher", id: "teacher", avatar: avatar || null } }, 200);
        }

        await env.DB.prepare("UPDATE students SET avatar = ?, updated_at = ? WHERE id = ?")
          .bind(avatar || null, now, auth.studentId)
          .run();

        return json(
          {
            success: true,
            avatar: avatar || null,
            profile: { role: "student", id: auth.studentId, avatar: avatar || null },
          },
          200
        );
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (
      (request.method === "GET" || request.method === "HEAD") &&
      url.pathname.startsWith("/avatars/")
    ) {
      const encodedKey = url.pathname.slice("/avatars/".length);
      const key = decodeURIComponent(encodedKey);
      const object = await env.BUCKET.get(key);

      if (!object) {
        return new Response("Object not found", {
          status: 404,
          headers: corsHeaders,
        });
      }

      const headers = {
        ...corsHeaders,
        "Content-Type":
          object.httpMetadata?.contentType || "application/octet-stream",
        "Cache-Control": "public, max-age=31536000, immutable",
      };

      if (request.method === "HEAD") {
        return new Response(null, { headers });
      }

      return new Response(object.body, { headers });
    }
    // ✅ DEBUG ROUTE (standalone)
if (
  request.method === "GET" &&
  url.pathname.startsWith("/teacher/debug/students/")
) {
  const auth = await authenticate(request, env);
  if (!auth || auth.role !== "teacher") {
    return json({ error: "Unauthorized" }, 401);
  }

  const id = url.pathname.split("/").pop();

  const row = await env.DB.prepare(
    "SELECT id, name, class FROM students WHERE id = ?"
  ).bind(id).first();

  if (!row) {
    return json({ error: "Not found" }, 404);
  }

  return json(row);
}
    if (request.method === "POST" && url.pathname === "/teacher/announcements") {
      const auth = await authenticate(request, env);
      if (!auth) {
        return json({ error: "Unauthorized" }, 401);
      }
      if (auth.role !== "teacher") {
        return json({ error: "Forbidden" }, 403);
      }

      try {
        await ensureAnnouncementTables(env);
        const form = await request.formData();
        const body = (form.get("body") || "").toString().trim();
        const targetType = (form.get("targetType") || "").toString();
        const targetClassRaw = form.get("targetClass");
        const targetClass = targetClassRaw ? targetClassRaw.toString() : "";

        if (!body) {
          return json({ error: "Missing body" }, 400);
        }

        if (!["all", "class", "students"].includes(targetType)) {
          return json({ error: "Invalid targetType" }, 400);
        }

        if (targetType === "class" && !targetClass) {
          return json({ error: "Missing targetClass" }, 400);
        }

        let students = [];
        if (targetType === "students") {
          const studentsRaw = form.get("students");
          if (!studentsRaw) {
            return json({ error: "Missing students" }, 400);
          }
          try {
            const parsed = JSON.parse(studentsRaw.toString());
            if (Array.isArray(parsed)) {
              students = parsed
                .map((entry) => ({
                  id: entry?.id?.toString?.() || "",
                  name: entry?.name?.toString?.() || "",
                  class: entry?.class?.toString?.() || entry?.className?.toString?.() || "",
                }))
                .filter((entry) => entry.id && entry.name && entry.class);
            }
          } catch {
            return json({ error: "Invalid students JSON" }, 400);
          }
          if (students.length === 0) {
            return json({ error: "No valid students" }, 400);
          }
        }

        const createdAt = new Date().toISOString();
        const insertAnnouncement = await env.DB.prepare(
          "INSERT INTO announcements (body, target_type, target_class, created_at) VALUES (?, ?, ?, ?)"
        )
          .bind(body, targetType, targetType === "class" ? targetClass : null, createdAt)
          .run();

        const announcementId = insertAnnouncement?.meta?.last_row_id;
        if (!announcementId) {
          return json({ error: "Failed to create announcement" }, 500);
        }

        if (targetType === "students") {
          const recipientStatements = students.map((student) =>
            env.DB.prepare(
              "INSERT INTO announcement_recipients (announcement_id, student_id, student_name, student_class) VALUES (?, ?, ?, ?)"
            ).bind(announcementId, student.id, student.name, student.class)
          );
          if (recipientStatements.length > 0) {
            await env.DB.batch(recipientStatements);
          }
        }

        const files = form.getAll("files");
        for (const file of files) {
          if (!file || typeof file === "string") continue;
          const key = `${Date.now()}-${file.name}`;
          const putOptions = file.type
            ? { httpMetadata: { contentType: file.type } }
            : undefined;
          await env.BUCKET.put(key, file.stream(), putOptions);

          await env.DB.prepare(
            "INSERT INTO announcement_files (announcement_id, filename, key, content_type, created_at) VALUES (?, ?, ?, ?, ?)"
          )
            .bind(
              announcementId,
              file.name,
              key,
              file.type || null,
              new Date().toISOString()
            )
            .run();
        }

        return json({ success: true, id: announcementId }, 200);
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (request.method === "GET" && url.pathname === "/teacher/announcements") {
      const auth = await authenticate(request, env);
      if (!auth) {
        return json({ error: "Unauthorized" }, 401);
      }
      if (auth.role !== "teacher") {
        return json({ error: "Forbidden" }, 403);
      }

      try {
        await ensureAnnouncementTables(env);
        const { results } = await env.DB.prepare(
          "SELECT id, body, target_type, target_class, created_at FROM announcements ORDER BY id DESC"
        ).all();

        const announcements = (results || []).map((row) => ({
          id: row.id,
          body: row.body,
          created_at: row.created_at,
          target_type: row.target_type,
          target_class: row.target_class,
          files: [],
        }));

        const ids = announcements.map((row) => row.id);
        if (ids.length > 0) {
          const placeholders = ids.map(() => "?").join(",");
          const filesQuery = await env.DB.prepare(
            `SELECT announcement_id, filename, key FROM announcement_files WHERE announcement_id IN (${placeholders}) ORDER BY id ASC`
          )
            .bind(...ids)
            .all();

          const filesByAnnouncement = new Map();
          for (const fileRow of filesQuery.results || []) {
            const list = filesByAnnouncement.get(fileRow.announcement_id) || [];
            list.push({
              filename: fileRow.filename,
              key: fileRow.key,
              fileUrl: `${publicBase}/${encodeURIComponent(fileRow.key)}`,
            });
            filesByAnnouncement.set(fileRow.announcement_id, list);
          }

          for (const announcement of announcements) {
            announcement.files = filesByAnnouncement.get(announcement.id) || [];
          }
        }

        return json({ success: true, announcements }, 200);
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (request.method === "DELETE" && url.pathname.startsWith("/teacher/announcements/")) {
      const auth = await authenticate(request, env);
      if (!auth) {
        return json({ error: "Unauthorized" }, 401);
      }
      if (auth.role !== "teacher") {
        return json({ error: "Forbidden" }, 403);
      }

      try {
        await ensureAnnouncementTables(env);
        const idPart = url.pathname.slice("/teacher/announcements/".length);
        const announcementId = Number.parseInt(idPart, 10);
        if (!Number.isFinite(announcementId)) {
          return json({ error: "Invalid announcement id" }, 400);
        }

        const { results } = await env.DB.prepare(
          "SELECT key FROM announcement_files WHERE announcement_id = ?"
        )
          .bind(announcementId)
          .all();

        const keys = (results || [])
          .map((row) => row.key)
          .filter((key) => typeof key === "string" && key.length > 0);

        if (keys.length > 0) {
          await env.BUCKET.delete(keys);
        }

        await env.DB.prepare(
          "DELETE FROM announcement_recipients WHERE announcement_id = ?"
        )
          .bind(announcementId)
          .run();
        await env.DB.prepare(
          "DELETE FROM announcement_files WHERE announcement_id = ?"
        )
          .bind(announcementId)
          .run();
        await env.DB.prepare("DELETE FROM announcements WHERE id = ?")
          .bind(announcementId)
          .run();

        return json({ success: true }, 200);
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (
      request.method === "DELETE" &&
      url.pathname.startsWith("/teacher/announcement-files/")
    ) {
      const auth = await authenticate(request, env);
      if (!auth) {
        return json({ error: "Unauthorized" }, 401);
      }
      if (auth.role !== "teacher") {
        return json({ error: "Forbidden" }, 403);
      }

      try {
        await ensureAnnouncementTables(env);
        const idPart = url.pathname.slice("/teacher/announcement-files/".length);
        const fileId = Number.parseInt(idPart, 10);
        if (!Number.isFinite(fileId)) {
          return json({ error: "Invalid file id" }, 400);
        }

        const fileRow = await env.DB.prepare(
          "SELECT id, key FROM announcement_files WHERE id = ? LIMIT 1"
        )
          .bind(fileId)
          .first();

        if (!fileRow) {
          return json({ error: "Not found" }, 404);
        }

        if (fileRow.key) {
          await env.BUCKET.delete(fileRow.key);
        }

        await env.DB.prepare("DELETE FROM announcement_files WHERE id = ?")
          .bind(fileId)
          .run();

        return json({ success: true }, 200);
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (request.method === "GET" && url.pathname === "/student/announcements") {
      const auth = await authenticate(request, env);
      if (!auth) {
        return json({ error: "Unauthorized" }, 401);
      }
      if (auth.role !== "student") {
        return json({ error: "Forbidden" }, 403);
      }

      try {
        await ensureAnnouncementTables(env);
        const student = await getStudent(env, auth.studentId);
        if (!student) {
          return json({ error: "Unauthorized" }, 401);
        }

        const { results } = await env.DB.prepare(
          "SELECT id, body, target_type, target_class, created_at FROM announcements WHERE target_type = 'all' OR (target_type = 'class' AND target_class = ?) OR (target_type = 'students' AND id IN (SELECT announcement_id FROM announcement_recipients WHERE student_id = ?)) ORDER BY id DESC"
        )
          .bind(student.class, student.id)
          .all();

        const announcements = (results || []).map((row) => ({
          id: row.id,
          body: row.body,
          created_at: row.created_at,
          target_type: row.target_type,
          target_class: row.target_class,
          files: [],
        }));

        const ids = announcements.map((row) => row.id);
        if (ids.length > 0) {
          const placeholders = ids.map(() => "?").join(",");
          const filesQuery = await env.DB.prepare(
            `SELECT announcement_id, filename, key FROM announcement_files WHERE announcement_id IN (${placeholders}) ORDER BY id ASC`
          )
            .bind(...ids)
            .all();

          const filesByAnnouncement = new Map();
          for (const fileRow of filesQuery.results || []) {
            const list = filesByAnnouncement.get(fileRow.announcement_id) || [];
            list.push({
              filename: fileRow.filename,
              key: fileRow.key,
              fileUrl: `${publicBase}/${encodeURIComponent(fileRow.key)}`,
            });
            filesByAnnouncement.set(fileRow.announcement_id, list);
          }

          for (const announcement of announcements) {
            announcement.files = filesByAnnouncement.get(announcement.id) || [];
          }
        }

        return json({ success: true, announcements }, 200);
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (request.method === "POST" && url.pathname === "/upload") {
      try {
        const form = await request.formData();
        const studentField = form.get("student");
        const classField = form.get("class");
        const fileField = form.get("file");
        const student = typeof studentField === "string" ? studentField : "";
        const studentClass = typeof classField === "string" ? classField : "";
        const file = fileField && typeof fileField !== "string" ? fileField : null;

        if (!student.trim() || !studentClass.trim()) {
          return json({ error: "Missing student or class" }, 400);
        }

        if (!file) {
          return json({ error: "Missing file" }, 400);
        }

        const key = `${Date.now()}-${file.name}`;
        await env.BUCKET.put(key, file.stream());

        await env.DB.prepare(
          "INSERT INTO submissions (student, class, filename, key, created_at) VALUES (?, ?, ?, ?, ?)"
        )
          .bind(student, studentClass, file.name, key, new Date().toISOString())
          .run();

        return json(
          {
            success: true,
            key,
            fileUrl: `${publicBase}/${encodeURIComponent(key)}`,
          },
          200
        );
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (request.method === "POST" && url.pathname === "/journal/entries") {
      try {
        await ensureTravelJournalTables(env);

        const contentType = request.headers.get("Content-Type") || "";
        let title = "";
        let transcript = "";
        let rawText = "";
        let audioFile = null;
        let sourceType = "text";

        if (contentType.includes("multipart/form-data")) {
          const form = await request.formData();
          title = typeof form.get("title") === "string" ? form.get("title").toString().trim() : "";
          transcript = typeof form.get("transcript") === "string" ? form.get("transcript").toString().trim() : "";
          rawText = typeof form.get("text") === "string" ? form.get("text").toString().trim() : "";
          const audioValue = form.get("audio");
          audioFile = audioValue && typeof audioValue !== "string" ? audioValue : null;

          if (audioFile) {
            sourceType = "audio";
          }
        } else {
          const body = await request.json();
          title = typeof body?.title === "string" ? body.title.trim() : "";
          transcript = typeof body?.transcript === "string" ? body.transcript.trim() : "";
          rawText = typeof body?.text === "string" ? body.text.trim() : "";
        }

        let transcriptionError = "";
        if (!transcript && audioFile) {
          try {
            const tx = await transcribeAudioIfPossible(env, audioFile);
            transcript = tx.transcript;
            if (!transcript && tx.error) {
              transcriptionError = tx.error;
            }
          } catch (e) {
            transcriptionError = e?.message || "Audio transcription failed";
          }
        }

        const finalTranscript = (transcript || rawText).trim();
        if (!finalTranscript) {
          return json({ error: transcriptionError || "Missing transcript/text" }, 400);
        }

        const categories = categorizeTranscript(finalTranscript);
        const createdAt = new Date().toISOString();

        const inserted = await env.DB.prepare(
          "INSERT INTO travel_journal_entries (title, source_type, transcript, raw_text, created_at) VALUES (?, ?, ?, ?, ?)"
        )
          .bind(title || null, sourceType, finalTranscript, rawText || null, createdAt)
          .run();

        const entryId = inserted?.meta?.last_row_id;
        if (!entryId) {
          return json({ error: "Failed to save entry" }, 500);
        }

        if (categories.length > 0) {
          const categoryStatements = categories.map((item) =>
            env.DB.prepare(
              "INSERT INTO travel_journal_categories (entry_id, category, detail) VALUES (?, ?, ?)"
            ).bind(entryId, item.category, item.detail)
          );
          await env.DB.batch(categoryStatements);
        }

        return json(
          {
            success: true,
            entry: {
              id: entryId,
              title: title || null,
              source_type: sourceType,
              transcript: finalTranscript,
              created_at: createdAt,
            },
            categories,
            transcription_error: transcriptionError || null,
          },
          200
        );
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (request.method === "GET" && url.pathname === "/journal/entries") {
      try {
        await ensureTravelJournalTables(env);
        const { results } = await env.DB.prepare(
          "SELECT id, title, source_type, transcript, raw_text, created_at FROM travel_journal_entries ORDER BY id DESC"
        ).all();

        const entries = results || [];
        if (entries.length === 0) {
          return json({ success: true, entries: [] }, 200);
        }

        const ids = entries.map((row) => row.id);
        const placeholders = ids.map(() => "?").join(",");
        const categoryRows = await env.DB.prepare(
          `SELECT entry_id, category, detail FROM travel_journal_categories WHERE entry_id IN (${placeholders}) ORDER BY id ASC`
        )
          .bind(...ids)
          .all();

        const categoriesByEntry = new Map();
        for (const row of categoryRows.results || []) {
          const list = categoriesByEntry.get(row.entry_id) || [];
          list.push({ category: row.category, detail: row.detail });
          categoriesByEntry.set(row.entry_id, list);
        }

        return json(
          {
            success: true,
            entries: entries.map((entry) => ({
              ...entry,
              categories: categoriesByEntry.get(entry.id) || [],
            })),
          },
          200
        );
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (request.method === "POST" && url.pathname === "/submit") {
      const token = getBearerToken(request);
      const auth = token ? await authenticate(request, env) : null;
      if (token && !auth) {
        return json({ success: false, error: "Unauthorized" }, 401);
      }
      if (auth && auth.role !== "student") {
        return json({ error: "Forbidden" }, 403);
      }

      let authStudent = null;
      if (auth) {
        const authStudentId =
          auth.studentId || auth.student_id || auth.id || auth.sub || null;
        if (!authStudentId) {
          return json({ success: false, error: "missing studentId" }, 401);
        }
        authStudent = await getStudentBasic(env, authStudentId);
        if (!authStudent) {
          return json({ success: false, error: "Unauthorized" }, 401);
        }
      }

      try {
        let form;
        try {
          form = await request.formData();
        } catch (e) {
          return json({ error: e?.message || "Invalid form data" }, 400);
        }

        const fileField = form.get("file");
        const file = fileField && typeof fileField !== "string" ? fileField : null;
        const filenameFromFile =
          file && typeof file.name === "string" ? file.name : "";
        let filename = filenameFromFile;
        const textField = form.get("text") ?? form.get("homework");
        if (textField !== null && textField !== undefined && typeof textField !== "string") {
          return json({ error: "Invalid text" }, 400);
        }
        const text = typeof textField === "string" ? textField.trim() : "";

        if (!file && !text) {
          return json({ error: "Missing file or text" }, 400);
        }

        if (!filename) {
          const timestamp = Date.now();
          const nameForFilename = authStudent?.name || "unknown";
          filename = `homework-${nameForFilename}-${timestamp}.txt`;
        }

        let studentName = "";
        let studentClass = "";
        if (authStudent) {
          studentName = authStudent.name || "";
          studentClass = authStudent.class || "";
        } else {
          const studentField = form.get("student");
          if (typeof studentField === "string") {
            const candidate = studentField.trim();
            const normalized = candidate.toLowerCase();
            if (
              candidate &&
              normalized !== "()" &&
              normalized !== "???" &&
              normalized !== "unknown"
            ) {
              studentName = candidate;
            }
          }

          if (!studentName && filename) {
            const parts = filename.split("-");
            if (parts.length >= 2 && parts[1]) {
              studentName = parts[1];
            }
          }

          if (!studentName) {
            studentName = "unknown";
          }

          const classField = form.get("class");
          studentClass =
            typeof classField === "string" ? classField.trim() : "";
        }

        let key = "";
        if (file) {
          key = `submissions/${filename}`;
          const putOptions = file.type
            ? { httpMetadata: { contentType: file.type } }
            : undefined;
          await env.BUCKET.put(key, file.stream(), putOptions);
        }

        const createdAt = new Date().toISOString();
        const hasStudentId = await ensureColumn(env, "submissions", "student_id", "TEXT");
        if (!hasStudentId) {
          return json({ error: "Missing student_id column" }, 500);
        }

        const hasText = text
          ? await ensureColumn(env, "submissions", "text", "TEXT")
          : await hasColumn(env, "submissions", "text");

        if (text && !hasText) {
          return json({ error: "Missing text column" }, 500);
        }

        if (hasText) {
          await env.DB.prepare(
            "INSERT INTO submissions (student_id, student, class, filename, key, text, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
          )
            .bind(
              authStudent ? authStudent.id : null,
              studentName,
              studentClass,
              filename,
              key,
              text || null,
              createdAt
            )
            .run();
        } else {
          await env.DB.prepare(
            "INSERT INTO submissions (student_id, student, class, filename, key, created_at) VALUES (?, ?, ?, ?, ?, ?)"
          )
            .bind(
              authStudent ? authStudent.id : null,
              studentName,
              studentClass,
              filename,
              key,
              createdAt
            )
            .run();
        }

        return json({ success: true }, 200);
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (
      request.method === "GET" &&
      url.pathname.startsWith("/teacher/debug/students/")
    ) {
      const auth = await authenticate(request, env);
      if (!auth) {
        return json({ error: "Unauthorized" }, 401);
      }
      if (auth.role !== "teacher") {
        return json({ error: "Forbidden" }, 403);
      }

      try {
        const id = url.pathname.slice("/teacher/debug/students/".length);
        if (!id) {
          return json({ error: "Missing student id" }, 400);
        }
        const student = await env.DB.prepare(
          "SELECT id, name, class FROM students WHERE id = ?"
        )
          .bind(id)
          .first();
        if (!student) {
          return json({ error: "Not found" }, 404);
        }
        return json(student, 200);
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (
      (request.method === "GET" || request.method === "HEAD") &&
      url.pathname === "/submissions"
    ) {
      try {
        const { results } = await env.DB.prepare(
          "SELECT id, student, class, filename, key, created_at FROM submissions ORDER BY id DESC"
        ).all();

        const submissions = (results || []).map((row) => {
          const decodedFilename = decodeMaybe(row.filename);
          return {
            id: row.id,
            student: row.student,
            class: row.class,
            filename: row.filename,
            key: row.key,
            fileUrl: row.key ? `${publicBase}/${encodeURIComponent(row.key)}` : "",
            created_at: row.created_at,
            displayStudent: resolveDisplayStudent(row.student, row.filename),
            displayFilename: decodedFilename || row.filename || "",
          };
        });

        const payload = { success: true, submissions };
        const headers = {
          ...corsHeaders,
          "Content-Type": "application/json; charset=utf-8",
        };

        if (request.method === "HEAD") {
          return new Response(null, { status: 200, headers });
        }

        return new Response(JSON.stringify(payload), { status: 200, headers });
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (
      request.method === "DELETE" &&
      url.pathname.startsWith("/submissions/")
    ) {
      const auth = await authenticate(request, env);
      if (!auth || auth.role !== "teacher") {
        return json({ error: "Unauthorized" }, 401);
      }

      const idRaw = url.pathname.slice("/submissions/".length);
      const submissionId = Number(idRaw);
      if (!idRaw || !Number.isFinite(submissionId)) {
        return json({ error: "Invalid submission id" }, 400);
      }

      try {
        const submission = await env.DB.prepare(
          "SELECT id, key FROM submissions WHERE id = ?"
        )
          .bind(submissionId)
          .first();

        if (!submission) {
          return json({ error: "Not found" }, 404);
        }

        const key = typeof submission.key === "string" ? submission.key : "";
        if (key) {
          await env.BUCKET.delete(key);
        }

        const result = await env.DB.prepare("DELETE FROM submissions WHERE id = ?")
          .bind(submissionId)
          .run();

        if (!result?.changes) {
          return json({ error: "Not found" }, 404);
        }

        return json({ ok: true }, 200);
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (
      request.method === "POST" &&
      url.pathname === "/teacher/admin/seed-students"
    ) {
      const auth = await authenticate(request, env);
if (!auth) {
  return json({ error: "Unauthorized" }, 401);
}
if (auth.role !== "teacher") {
  return json({ error: "Forbidden" }, 403);
}

      let body = null;
      try {
        body = await request.json();
      } catch {
        return json({ error: "Invalid request" }, 400);
      }

      if (!body || body.confirm !== "SEED-STUDENTS") {
        return json({ error: "Missing confirmation" }, 400);
      }

      const classOneNames = [
  "安岚",
  "陈思羽",
  "陈雨瞳",
  "陈泽谦",
  "费欣然",
  "贺雨彤",
  "康育宁",
  "寇俊宇",
  "李谷嘉琪",
  "李牧洋",
  "李沛泽",
  "李祎伊",
  "林子歆",
  "刘腾岳",
  "刘雨琪",
  "龙锦航",
  "罗一一",
  "马胜恩",
  "彭心怡",
  "钱昕冉",
  "饶正豪",
  "孙宁远",
  "谭博文",
  "谭智文",
  "田罗润",
  "田罗滋",
  "王丰宁",
  "王锦豪",
  "王一为",
  "王艺霓",
  "王艺童",
  "王子政",
  "席曹人",
  "席一维",
  "张婧舒",
  "鄢桢煦",
  "游若语",
  "袁晗灵",
  "张欣研",
  "张熠宸",
  "张雨涵",
  "张哲浩",
  "张祖仪",
  "赵晗彤",
  "周楷哲",
  "周熠骞",
];

      const classTwoNames = [
  "陈林汐",
  "陈诺李",
  "陈天祺",
  "陈怡涵",
  "陈语诺",
  "邓桥宇",
  "方晟睿",
  "冯宥超",
  "胡钰凌",
  "康君瑞",
  "兰靖涵",
  "兰沛忆",
  "李灵溪",
  "李沛泽",
  "李思锜",
  "廖星瑞",
  "蔺靖轩",
  "刘杭鑫",
  "刘俊辰",
  "刘婉妤",
  "刘羽瞳",
  "明子杰",
  "屈开依",
  "全宸希",
  "任可",
  "谭骁东旭",
  "汪可歆",
  "王昊奇",
  "王锦城",
  "王睿宸",
  "王彦熙",
  "王祚逸",
  "夏载熙",
  "谢直航",
  "徐熙瑶",
  "徐梓钦",
  "薛蕊沄",
  "杨晨曦",
  "杨子煜",
  "姚嘉瑞",
  "张洛祎",
  "张熙唯",
  "左知为",
  "曾浩诚"
];

      const upsertSql =
        "INSERT INTO students (id, name, class, password_hash, avatar, updated_at) VALUES (?, ?, ?, ?, NULL, ?) ON CONFLICT(id) DO UPDATE SET name = excluded.name, class = excluded.class, updated_at = excluded.updated_at";

      try {
        const defaultHash = await hashPassword(DEFAULT_PASSWORD);
        const now = new Date().toISOString();
        const statements = [];

        for (let i = 0; i < classOneNames.length; i += 1) {
          const id = `class-one-${i + 1}`;
          statements.push(
            env.DB.prepare(upsertSql).bind(
              id,
              classOneNames[i],
              "Class One",
              defaultHash,
              now
            )
          );
        }

        for (let i = 0; i < classTwoNames.length; i += 1) {
          const id = `class-two-${i + 1}`;
          statements.push(
            env.DB.prepare(upsertSql).bind(
              id,
              classTwoNames[i],
              "Class Two",
              defaultHash,
              now
            )
          );
        }

        await env.DB.batch(statements);
        return json(
          { ok: true, classOne: classOneNames.length, classTwo: classTwoNames.length },
          200
        );
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (
      request.method === "POST" &&
      url.pathname === "/teacher/admin/reset-passwords"
    ) {
      const auth = await authenticate(request, env);
      if (!auth) {
        return json({ error: "Unauthorized" }, 401);
      }
      if (auth.role !== "teacher") {
        return json({ error: "Forbidden" }, 403);
      }

      let body = null;
      try {
        body = await request.json();
      } catch {
        return json({ error: "Invalid request" }, 400);
      }

      if (!body || body.confirm !== "RESET-ALL-PASSWORDS") {
        return json({ error: "Missing confirmation" }, 400);
      }

      try {
        const defaultHash = await hashPassword(DEFAULT_PASSWORD);
        const now = new Date().toISOString();

        await env.DB.prepare(
          "UPDATE teacher_accounts SET password_hash = ?, updated_at = ? WHERE id = ?"
        )
          .bind(defaultHash, now, "teacher")
          .run();

        const result = await env.DB.prepare(
          "UPDATE students SET password_hash = ?, updated_at = ?"
        )
          .bind(defaultHash, now)
          .run();

        return json(
          {
            ok: true,
            reset_to: DEFAULT_PASSWORD,
            students_updated: result?.changes || 0,
          },
          200
        );
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (
      request.method === "POST" &&
      url.pathname === "/teacher/admin/fix-submission-student"
    ) {
      const auth = await authenticate(request, env);
      if (!auth) {
        return json({ error: "Unauthorized" }, 401);
      }
      if (auth.role !== "teacher") {
        return json({ error: "Forbidden" }, 403);
      }

      let body = null;
      try {
        body = await request.json();
      } catch {
        return json({ error: "Invalid request" }, 400);
      }

      const submissionId = body?.submission_id;
      const studentId =
        typeof body?.student_id === "string" ? body.student_id.trim() : "";

      if (!Number.isFinite(submissionId) || !studentId) {
        return json({ error: "Invalid request" }, 400);
      }

      try {
        const result = await env.DB.prepare(
          "UPDATE submissions SET student_id = ? WHERE id = ?"
        )
          .bind(studentId, submissionId)
          .run();

        if (!result?.changes) {
          return json({ error: "Not found" }, 404);
        }

        return json(
          { ok: true, submission_id: submissionId, student_id: studentId },
          200
        );
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (request.method === "GET" && url.pathname === "/teacher/students") {
      const auth = await authenticate(request, env);
      if (!auth) {
        return json({ error: "Unauthorized" }, 401);
      }
      if (auth.role !== "teacher") {
        return json({ error: "Forbidden" }, 403);
      }

      try {
        const { results } = await env.DB.prepare(
          "SELECT id, name, class FROM students ORDER BY class, LENGTH(id), id"
        ).all();
        return json({ success: true, students: results || [] }, 200);
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (
      request.method === "PUT" &&
      url.pathname.startsWith("/teacher/students/")
    ) {
      const auth = await authenticate(request, env);
      if (!auth) {
        return json({ error: "Unauthorized" }, 401);
      }
      if (auth.role !== "teacher") {
        return json({ error: "Forbidden" }, 403);
      }

      try {
        const id = url.pathname.slice("/teacher/students/".length);
        if (!id) {
          return json({ error: "Missing student id" }, 400);
        }

        const body = await request.json();
        const name = typeof body?.name === "string" ? body.name.trim() : "";
        const studentClass = typeof body?.class === "string" ? body.class.trim() : "";

        if (!name || !studentClass) {
          return json({ error: "Invalid request" }, 400);
        }

        const result = await env.DB.prepare(
          "UPDATE students SET name = ?, class = ? WHERE id = ?"
        )
          .bind(name, studentClass, id)
          .run();

        if (!result?.changes) {
          return json({ error: "Not found" }, 404);
        }

        const updated = await env.DB.prepare(
          "SELECT id, name, class FROM students WHERE id = ?"
        )
          .bind(id)
          .first();

        if (!updated) {
          return json({ error: "Not found" }, 404);
        }

        return json(
          { ok: true, id: updated.id, name: updated.name, class: updated.class },
          200
        );
      } catch (e) {
        return json({ error: e?.message || "Server error" }, 500);
      }
    }

    if (
      (request.method === "GET" || request.method === "HEAD") &&
      url.pathname.startsWith("/files/")
    ) {
      const encodedKey = url.pathname.slice("/files/".length);
      let key = "";
      try {
        key = decodeURIComponent(encodedKey);
      } catch {
        return json({ error: "Invalid key" }, 400);
      }

      const keyBasename = key.includes("/") ? key.split("/").pop() : key;
      const nameSource = keyBasename || key;
      const firstDash = nameSource.indexOf("-");
      const originalName = firstDash >= 0 ? nameSource.slice(firstDash + 1) : nameSource;

      const object = await env.BUCKET.get(key);

      if (!object) {
        return new Response("Object not found", {
          status: 404,
          headers: corsHeaders,
        });
      }

      const headers = {
        ...corsHeaders,
        "Content-Type":
          object.httpMetadata?.contentType || "application/octet-stream",
        "Content-Disposition": buildContentDisposition(originalName || "file"),
        "Cache-Control": "private, max-age=0",
      };

      if (request.method === "HEAD") {
        return new Response(null, { headers });
      }

      return new Response(object.body, { headers });
    }

    return json({ error: "Not Found" }, 404);
  },
};
