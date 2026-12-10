const crypto = require('node:crypto');

const ALLOWED_EXTENSIONS = new Set([
  'mp3',
  'wav',
  'm4a',
  'aac',
  'ogg',
  'flac',
  'webm',
  'aiff',
]);

function encodeRfc3986(str) {
  return encodeURIComponent(str).replace(/[!'()*]/g, (c) => {
    return '%' + c.charCodeAt(0).toString(16).toUpperCase();
  });
}

function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function hmac(key, data) {
  return crypto.createHmac('sha256', key).update(data).digest();
}

function getSigningKey(secretKey, dateStamp, region, service) {
  const kDate = hmac('AWS4' + secretKey, dateStamp);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, service);
  return hmac(kService, 'aws4_request');
}

function getB2Config() {
  const keyId = (process.env.B2_KEY_ID || '').trim();
  const appKey = (process.env.B2_APPLICATION_KEY || '').trim();
  const bucket = (process.env.B2_BUCKET_NAME || 'the-funk-messengers').trim();
  let endpoint = (process.env.B2_ENDPOINT || '').trim();
  let region = (process.env.B2_REGION || '').trim();

  if (!keyId || !appKey || !endpoint) {
    return null;
  }

  if (!endpoint.startsWith('https://') && !endpoint.startsWith('http://')) {
    endpoint = 'https://' + endpoint;
  }

  let parsed;
  try {
    parsed = new URL(endpoint);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'https:' || !parsed.hostname.endsWith('.backblazeb2.com')) {
    return null;
  }

  let host = parsed.hostname;
  if (host.toLowerCase().startsWith(bucket.toLowerCase() + '.')) {
    host = host.slice(bucket.length + 1);
  }

  if (!region) {
    const match = host.match(/^s3\.([a-z0-9-]+)\.backblazeb2\.com$/i);
    region = match ? match[1] : 'us-west-004';
  }

  return {
    keyId,
    appKey,
    bucket,
    host,
    region,
  };
}

function presignB2Url({
  method,
  host,
  region,
  bucket,
  key,
  keyId,
  appKey,
  expiresIn,
  downloadFileName,
}) {
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const credentialScope = `${dateStamp}/${region}/s3/aws4_request`;

  const canonicalUri =
    '/' +
    encodeRfc3986(bucket) +
    '/' +
    key
      .split('/')
      .map((part) => encodeRfc3986(part))
      .join('/');

  const queryParams = [
    ['X-Amz-Algorithm', 'AWS4-HMAC-SHA256'],
    ['X-Amz-Credential', `${keyId}/${credentialScope}`],
    ['X-Amz-Date', amzDate],
    ['X-Amz-Expires', String(expiresIn)],
    ['X-Amz-SignedHeaders', 'host'],
  ];

  if (downloadFileName) {
    const safeDownload = String(downloadFileName).replace(/["\r\n\\]/g, '_');
    queryParams.push([
      'response-content-disposition',
      `attachment; filename="${safeDownload}"`,
    ]);
  }

  queryParams.sort((a, b) => a[0].localeCompare(b[0]));

  const canonicalQuery = queryParams
    .map(([k, v]) => `${encodeRfc3986(k)}=${encodeRfc3986(v)}`)
    .join('&');

  const canonicalHeaders = `host:${host}\n`;
  const signedHeaders = 'host';
  const payloadHash = 'UNSIGNED-PAYLOAD';

  const canonicalRequest = [
    method,
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join('\n');

  const signingKey = getSigningKey(appKey, dateStamp, region, 's3');
  const signature = crypto.createHmac('sha256', signingKey).update(stringToSign).digest('hex');

  return `https://${host}${canonicalUri}?${canonicalQuery}&X-Amz-Signature=${signature}`;
}

async function deleteB2Object({ host, region, bucket, key, keyId, appKey }) {
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const credentialScope = `${dateStamp}/${region}/s3/aws4_request`;

  const canonicalUri =
    '/' +
    encodeRfc3986(bucket) +
    '/' +
    key
      .split('/')
      .map((part) => encodeRfc3986(part))
      .join('/');

  const payloadHash = 'UNSIGNED-PAYLOAD';
  const canonicalHeaders = `host:${host}\nx-amz-content-sha256:${payloadHash}\nx-amz-date:${amzDate}\n`;
  const signedHeaders = 'host;x-amz-content-sha256;x-amz-date';

  const canonicalRequest = [
    'DELETE',
    canonicalUri,
    '',
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join('\n');

  const signingKey = getSigningKey(appKey, dateStamp, region, 's3');
  const signature = crypto.createHmac('sha256', signingKey).update(stringToSign).digest('hex');
  const authorization = `AWS4-HMAC-SHA256 Credential=${keyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  await fetch(`https://${host}${canonicalUri}`, {
    method: 'DELETE',
    headers: {
      Host: host,
      'x-amz-date': amzDate,
      'x-amz-content-sha256': payloadHash,
      Authorization: authorization,
    },
  });
}

let b2CorsVerified = false;

async function ensureB2Cors(b2) {
  if (b2CorsVerified) return { corsReady: true };
  try {
    const basicAuth = Buffer.from(`${b2.keyId}:${b2.appKey}`).toString('base64');
    const authRes = await fetch('https://api.backblazeb2.com/b2api/v2/b2_authorize_account', {
      headers: { Authorization: `Basic ${basicAuth}` },
    });
    if (!authRes.ok) {
      return { corsReady: false, authStatus: authRes.status };
    }
    const authJson = await authRes.json();
    const caps =
      authJson.allowed && Array.isArray(authJson.allowed.capabilities)
        ? authJson.allowed.capabilities
        : [];

    const listBody = { accountId: authJson.accountId };
    if (authJson.allowed && authJson.allowed.bucketId) {
      listBody.bucketId = authJson.allowed.bucketId;
    } else {
      listBody.bucketName = b2.bucket;
    }

    const listRes = await fetch(`${authJson.apiUrl}/b2api/v2/b2_list_buckets`, {
      method: 'POST',
      headers: {
        Authorization: authJson.authorizationToken,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(listBody),
    });
    if (!listRes.ok) {
      return { corsReady: false };
    }
    const listJson = await listRes.json();
    const buckets = Array.isArray(listJson.buckets) ? listJson.buckets : [];
    const bucket = buckets.find((x) => x.bucketName === b2.bucket) || buckets[0];
    if (!bucket) {
      return { corsReady: false };
    }

    const rules = Array.isArray(bucket.corsRules) ? bucket.corsRules : [];
    const hasS3Put = rules.some(
      (r) =>
        Array.isArray(r.allowedOperations) &&
        r.allowedOperations.includes('s3_put') &&
        r.allowedOperations.includes('s3_get') &&
        Array.isArray(r.allowedHeaders) &&
        (r.allowedHeaders.includes('*') ||
          r.allowedHeaders.some((h) => String(h).toLowerCase() === 'content-type'))
    );

    if (hasS3Put) {
      b2CorsVerified = true;
      return { corsReady: true };
    }

    if (!caps.includes('writeBuckets')) {
      return { corsReady: false, corsMissingPut: true };
    }

    const updateRes = await fetch(`${authJson.apiUrl}/b2api/v2/b2_update_bucket`, {
      method: 'POST',
      headers: {
        Authorization: authJson.authorizationToken,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        accountId: authJson.accountId,
        bucketId: bucket.bucketId,
        bucketType: bucket.bucketType,
        ifRevisionIs: bucket.revision,
        corsRules: [
          {
            corsRuleName: 'studioBrowserAudio',
            allowedOrigins: ['*'],
            allowedOperations: [
              's3_put',
              's3_get',
              's3_head',
              's3_delete',
              'b2_download_file_by_name',
              'b2_upload_file',
            ],
            allowedHeaders: ['*'],
            exposeHeaders: ['ETag'],
            maxAgeSeconds: 3600,
          },
        ],
      }),
    });

    if (updateRes.ok) {
      b2CorsVerified = true;
      return { corsReady: true, updated: true };
    }
    return { corsReady: false, corsMissingPut: true };
  } catch {
    return { corsReady: false };
  }
}

function isValidUuid(value) {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)
  );
}

function sanitizeFileName(rawName) {
  if (typeof rawName !== 'string') return null;
  const base = rawName.split(/[\\/]/).pop().trim();
  if (!base || base.length > 180) return null;
  const cleaned = base.replace(/[^a-zA-Z0-9._-]/g, '_');
  const lastDot = cleaned.lastIndexOf('.');
  if (lastDot <= 0) return null;
  const ext = cleaned.slice(lastDot + 1).toLowerCase();
  if (!ALLOWED_EXTENSIONS.has(ext)) return null;
  return cleaned;
}

async function verifyUserAndRls(req) {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    return { status: 401, error: 'Nicht angemeldet (Token fehlt).' };
  }
  const token = authHeader.slice(7).trim();
  if (!token) {
    return { status: 401, error: 'Ungültiges Auth-Token.' };
  }

  const supabaseUrl =
    process.env.SUPABASE_URL ||
    process.env.VITE_SUPABASE_URL ||
    'https://jwsofkeavisjoarplpmc.supabase.co';
  const anonKey =
    process.env.SUPABASE_ANON_KEY ||
    process.env.VITE_SUPABASE_ANON_KEY ||
    req.headers['x-supabase-anon-key'] ||
    '';

  if (!anonKey) {
    return { status: 500, error: 'Supabase Publishable Key fehlt.' };
  }

  const userRes = await fetch(`${supabaseUrl}/auth/v1/user`, {
    headers: {
      apikey: anonKey,
      Authorization: `Bearer ${token}`,
    },
  });

  if (!userRes.ok) {
    return { status: 401, error: 'Sitzung abgelaufen oder ungültig.' };
  }

  const user = await userRes.json();
  if (!user || !user.id) {
    return { status: 401, error: 'Benutzer nicht gefunden.' };
  }

  return { supabaseUrl, anonKey, token, user };
}

const ALLOWED_DEFAULT_NAMES = ['Jan', 'Darius', 'Ben', 'Julius'];

async function handleNameLogin(req, res, body) {
  const serviceKey = (process.env.SUPABASE_SERVICE_ROLE_KEY || '').trim();
  const supabaseUrl =
    process.env.SUPABASE_URL ||
    process.env.VITE_SUPABASE_URL ||
    'https://jwsofkeavisjoarplpmc.supabase.co';

  if (!serviceKey) {
    return res.status(503).json({
      code: 'SERVICE_ROLE_MISSING',
      error:
        'In Vercel fehlt noch die Umgebungsvariable SUPABASE_SERVICE_ROLE_KEY für den Namens-Login.',
    });
  }

  const rawName = String(body.name || '').trim();
  if (!rawName || rawName.length < 2 || rawName.length > 40) {
    return res.status(400).json({ error: 'Bitte gib deinen Namen ein.' });
  }

  const normalized = rawName.toLowerCase();
  const adminHeaders = {
    apikey: serviceKey,
    'Content-Type': 'application/json',
  };
  if (!serviceKey.startsWith('sb_secret_')) {
    adminHeaders.Authorization = `Bearer ${serviceKey}`;
  }

  const [membersRes, bandsRes] = await Promise.all([
    fetch(`${supabaseUrl}/rest/v1/band_members?select=band_id,user_id,display_name,role`, {
      headers: adminHeaders,
    }),
    fetch(`${supabaseUrl}/rest/v1/bands?select=id,name&limit=1`, {
      headers: adminHeaders,
    }),
  ]);

  if (!membersRes.ok || !bandsRes.ok) {
    return res.status(500).json({ error: 'Band-Daten konnten nicht geladen werden.' });
  }

  const members = (await membersRes.json()) || [];
  const bands = (await bandsRes.json()) || [];
  const band = Array.isArray(bands) ? bands[0] : null;
  if (!band || !band.id) {
    return res.status(500).json({ error: 'Keine Band in der Datenbank gefunden.' });
  }

  const envNames = (process.env.BAND_MEMBER_NAMES || '')
    .split(',')
    .map((x) => x.trim())
    .filter(Boolean);
  const allowedList = envNames.length > 0 ? envNames : ALLOWED_DEFAULT_NAMES;

  const existingMember = members.find(
    (m) => m.display_name && String(m.display_name).trim().toLowerCase() === normalized
  );
  const allowedMatch = allowedList.find((n) => n.toLowerCase() === normalized);

  if (!existingMember && !allowedMatch) {
    return res.status(403).json({
      error: `Name „${rawName}“ ist für diese Band nicht freigeschaltet.`,
    });
  }

  const canonicalName = existingMember
    ? String(existingMember.display_name).trim()
    : allowedMatch;

  let userEmail = null;
  let userId = existingMember ? existingMember.user_id : null;

  if (userId) {
    const uRes = await fetch(`${supabaseUrl}/auth/v1/admin/users/${userId}`, {
      headers: adminHeaders,
    });
    if (uRes.ok) {
      const uJson = await uRes.json();
      if (uJson && uJson.email) {
        userEmail = uJson.email;
      }
    }
  }

  if (!userEmail) {
    const slug = canonicalName.toLowerCase().replace(/[^a-z0-9]/g, '');
    if (!slug) {
      return res.status(400).json({ error: 'Ungültiger Name.' });
    }
    const syntheticEmail = `${slug}@thefunkmessengers.de`;

    const createRes = await fetch(`${supabaseUrl}/auth/v1/admin/users`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({
        email: syntheticEmail,
        email_confirm: true,
        user_metadata: { display_name: canonicalName },
      }),
    });

    if (createRes.ok) {
      const created = await createRes.json();
      userId = created.id;
      userEmail = created.email || syntheticEmail;
    } else {
      const listRes = await fetch(`${supabaseUrl}/auth/v1/admin/users?page=1&per_page=100`, {
        headers: adminHeaders,
      });
      if (listRes.ok) {
        const listJson = await listRes.json();
        const users = Array.isArray(listJson.users) ? listJson.users : [];
        const found = users.find((u) => u.email && u.email.toLowerCase() === syntheticEmail);
        if (found) {
          userId = found.id;
          userEmail = found.email;
        }
      }
    }

    if (!userId || !userEmail) {
      return res.status(500).json({ error: 'Band-Account konnte nicht angelegt werden.' });
    }

    const alreadyInBand = members.some((m) => m.band_id === band.id && m.user_id === userId);
    if (!alreadyInBand) {
      const insRes = await fetch(`${supabaseUrl}/rest/v1/band_members`, {
        method: 'POST',
        headers: {
          ...adminHeaders,
          Prefer: 'return=minimal',
        },
        body: JSON.stringify({
          band_id: band.id,
          user_id: userId,
          display_name: canonicalName,
          role: 'member',
        }),
      });
      if (!insRes.ok) {
        const errTxt = await insRes.text().catch(() => '');
        return res.status(500).json({
          error: 'Mitglied konnte nicht eingetragen werden: ' + errTxt.slice(0, 120),
        });
      }
    }
  }

  const linkRes = await fetch(`${supabaseUrl}/auth/v1/admin/generate_link`, {
    method: 'POST',
    headers: adminHeaders,
    body: JSON.stringify({
      type: 'magiclink',
      email: userEmail,
    }),
  });

  if (!linkRes.ok) {
    const errTxt = await linkRes.text().catch(() => '');
    return res.status(500).json({
      error: 'Login-Token konnte nicht erstellt werden: ' + errTxt.slice(0, 120),
    });
  }

  const linkJson = await linkRes.json();
  const tokenHash =
    linkJson.hashed_token || (linkJson.properties && linkJson.properties.hashed_token);

  if (!tokenHash) {
    return res.status(500).json({ error: 'Login-Token fehlt in Supabase-Antwort.' });
  }

  return res.status(200).json({
    tokenHash,
    type: 'magiclink',
    displayName: canonicalName,
  });
}

async function handleGuestAction(req, res, body) {
  const serviceKey = (process.env.SUPABASE_SERVICE_ROLE_KEY || '').trim();
  const supabaseUrl =
    process.env.SUPABASE_URL ||
    process.env.VITE_SUPABASE_URL ||
    'https://jwsofkeavisjoarplpmc.supabase.co';

  if (!serviceKey) {
    return res.status(503).json({
      code: 'SERVICE_ROLE_MISSING',
      error:
        'In Vercel fehlt die Umgebungsvariable SUPABASE_SERVICE_ROLE_KEY für den Gast-Zugang.',
    });
  }

  const adminHeaders = {
    apikey: serviceKey,
    'Content-Type': 'application/json',
  };
  if (!serviceKey.startsWith('sb_secret_')) {
    adminHeaders.Authorization = `Bearer ${serviceKey}`;
  }

  const action = body.action;

  if (action === 'guest-songs') {
    const bandsRes = await fetch(`${supabaseUrl}/rest/v1/bands?select=id,name&limit=1`, {
      headers: adminHeaders,
    });
    if (!bandsRes.ok) {
      return res.status(500).json({ error: 'Band konnte nicht geladen werden.' });
    }
    const bands = (await bandsRes.json()) || [];
    const band = Array.isArray(bands) ? bands[0] : null;
    if (!band || !band.id) {
      return res.status(404).json({ error: 'Keine Band gefunden.' });
    }

    const songsRes = await fetch(
      `${supabaseUrl}/rest/v1/songs?band_id=eq.${band.id}&select=id,band_id,title,status,created_at,updated_at&order=updated_at.desc`,
      { headers: adminHeaders }
    );
    if (!songsRes.ok) {
      return res.status(500).json({ error: 'Songs konnten nicht geladen werden.' });
    }
    const songs = (await songsRes.json()) || [];

    let audioCounts = {};
    if (songs.length > 0) {
      const ids = songs.map((s) => s.id).join(',');
      const audRes = await fetch(
        `${supabaseUrl}/rest/v1/audio_files?song_id=in.(${ids})&select=id,song_id`,
        { headers: adminHeaders }
      );
      if (audRes.ok) {
        const audRows = (await audRes.json()) || [];
        audRows.forEach((a) => {
          audioCounts[a.song_id] = (audioCounts[a.song_id] || 0) + 1;
        });
      }
    }

    return res.status(200).json({
      band,
      songs: songs.map((s) => ({
        ...s,
        audio_count: audioCounts[s.id] || 0,
      })),
    });
  }

  if (action === 'guest-song-detail') {
    const { songId } = body;
    if (!isValidUuid(songId)) {
      return res.status(400).json({ error: 'Ungültige Song-ID.' });
    }

    const [songRes, audRes, structRes] = await Promise.all([
      fetch(
        `${supabaseUrl}/rest/v1/songs?id=eq.${songId}&select=id,band_id,title,status,created_at,updated_at`,
        { headers: adminHeaders }
      ),
      fetch(
        `${supabaseUrl}/rest/v1/audio_files?song_id=eq.${songId}&select=id,song_id,file_name,file_key,file_type,duration_seconds,created_at&order=created_at.desc`,
        { headers: adminHeaders }
      ),
      fetch(
        `${supabaseUrl}/rest/v1/song_ideas?song_id=eq.${songId}&title=eq.__SONG_STRUCTURE__&select=id,song_id,title,description`,
        { headers: adminHeaders }
      ),
    ]);

    if (!songRes.ok) {
      return res.status(500).json({ error: 'Song-Details konnten nicht geladen werden.' });
    }
    const songs = (await songRes.json()) || [];
    const song = Array.isArray(songs) ? songs[0] : null;
    if (!song) {
      return res.status(404).json({ error: 'Song nicht gefunden.' });
    }

    const audioFiles = audRes.ok ? (await audRes.json()) || [] : [];
    const ideas = structRes.ok ? (await structRes.json()) || [] : [];

    return res.status(200).json({ song, audioFiles, ideas });
  }

  if (action === 'guest-play-url') {
    const { audioFileId } = body;
    if (!isValidUuid(audioFileId)) {
      return res.status(400).json({ error: 'Ungültige Audio-ID.' });
    }

    const b2 = getB2Config();
    if (!b2) {
      return res.status(503).json({
        code: 'B2_NOT_CONFIGURED',
        error: 'Backblaze B2 Umgebungsvariablen fehlen in Vercel.',
      });
    }

    const audioRes = await fetch(
      `${supabaseUrl}/rest/v1/audio_files?id=eq.${audioFileId}&select=id,file_key,file_name`,
      { headers: adminHeaders }
    );
    const rows = audioRes.ok ? await audioRes.json() : [];
    const row = Array.isArray(rows) ? rows[0] : null;
    if (!row || !row.file_key || !row.file_key.startsWith('bands/') || row.file_key.includes('..')) {
      return res.status(404).json({ error: 'Audio-Datei nicht gefunden.' });
    }

    const playUrl = presignB2Url({
      method: 'GET',
      host: b2.host,
      region: b2.region,
      bucket: b2.bucket,
      key: row.file_key,
      keyId: b2.keyId,
      appKey: b2.appKey,
      expiresIn: 900,
      downloadFileName: body.download ? row.file_name : null,
    });

    return res.status(200).json({ playUrl, expiresIn: 900 });
  }

  return res.status(400).json({ error: 'Unbekannte Gast-Aktion.' });
}

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  let body = {};
  try {
    body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : req.body || {};
  } catch {
    return res.status(400).json({ error: 'Ungültiges JSON.' });
  }

  try {
    if (body.action === 'name-login') {
      return await handleNameLogin(req, res, body);
    }

    if (
      body.action === 'guest-songs' ||
      body.action === 'guest-song-detail' ||
      body.action === 'guest-play-url'
    ) {
      return await handleGuestAction(req, res, body);
    }

    const auth = await verifyUserAndRls(req);
    if (auth.error) {
      return res.status(auth.status).json({ error: auth.error });
    }

    const b2 = getB2Config();
    if (!b2) {
      return res.status(503).json({
        code: 'B2_NOT_CONFIGURED',
        error:
          'Backblaze B2 Umgebungsvariablen fehlen oder sind ungültig in Vercel (B2_KEY_ID, B2_APPLICATION_KEY, B2_ENDPOINT, B2_BUCKET_NAME).',
      });
    }

    const headers = {
      apikey: auth.anonKey,
      Authorization: `Bearer ${auth.token}`,
      'Content-Type': 'application/json',
    };

    const action = body.action;

    if (action === 'upload-url') {
      const { songId, fileName, contentType } = body;
      if (!isValidUuid(songId)) {
        return res.status(400).json({ error: 'Ungültige Song-ID.' });
      }
      const safeName = sanitizeFileName(fileName);
      if (!safeName) {
        return res.status(400).json({
          error: 'Nicht unterstütztes Audioformat. Erlaubt sind MP3, WAV, M4A, AAC, OGG, FLAC, AIFF.',
        });
      }

      const songRes = await fetch(
        `${auth.supabaseUrl}/rest/v1/songs?id=eq.${songId}&select=id,band_id`,
        { headers }
      );
      const songs = await songRes.json();
      const song = Array.isArray(songs) ? songs[0] : null;
      if (!song) {
        return res.status(403).json({ error: 'Kein Zugriff auf diesen Song.' });
      }

      const memRes = await fetch(
        `${auth.supabaseUrl}/rest/v1/band_members?band_id=eq.${song.band_id}&user_id=eq.${auth.user.id}&select=band_id`,
        { headers }
      );
      const mems = await memRes.json();
      if (!Array.isArray(mems) || mems.length === 0) {
        return res.status(403).json({ error: 'Nur Bandmitglieder dürfen Dateien hochladen.' });
      }

      const corsStatus = await ensureB2Cors(b2);

      const fileKey = `bands/${song.band_id}/songs/${song.id}/${crypto.randomUUID()}-${safeName}`;
      const uploadUrl = presignB2Url({
        method: 'PUT',
        host: b2.host,
        region: b2.region,
        bucket: b2.bucket,
        key: fileKey,
        keyId: b2.keyId,
        appKey: b2.appKey,
        expiresIn: 300,
      });

      return res.status(200).json({
        uploadUrl,
        fileKey,
        corsMissingPut: Boolean(corsStatus && corsStatus.corsMissingPut),
        contentType:
          typeof contentType === 'string' && contentType.startsWith('audio/')
            ? contentType
            : 'application/octet-stream',
      });
    }

    if (action === 'play-url') {
      const { audioFileId } = body;
      if (!isValidUuid(audioFileId)) {
        return res.status(400).json({ error: 'Ungültige Audio-ID.' });
      }

      const audioRes = await fetch(
        `${auth.supabaseUrl}/rest/v1/audio_files?id=eq.${audioFileId}&select=id,file_key,file_name`,
        { headers }
      );
      const rows = await audioRes.json();
      const row = Array.isArray(rows) ? rows[0] : null;
      if (!row || !row.file_key || !row.file_key.startsWith('bands/') || row.file_key.includes('..')) {
        return res.status(403).json({ error: 'Audio-Datei nicht gefunden oder kein Zugriff.' });
      }

      const playUrl = presignB2Url({
        method: 'GET',
        host: b2.host,
        region: b2.region,
        bucket: b2.bucket,
        key: row.file_key,
        keyId: b2.keyId,
        appKey: b2.appKey,
        expiresIn: 900,
        downloadFileName: body.download ? row.file_name : null,
      });

      return res.status(200).json({ playUrl, expiresIn: 900 });
    }

    if (action === 'delete') {
      const { audioFileId } = body;
      if (!isValidUuid(audioFileId)) {
        return res.status(400).json({ error: 'Ungültige Audio-ID.' });
      }

      const audioRes = await fetch(
        `${auth.supabaseUrl}/rest/v1/audio_files?id=eq.${audioFileId}&select=id,file_key`,
        { headers }
      );
      const rows = await audioRes.json();
      const row = Array.isArray(rows) ? rows[0] : null;
      if (!row) {
        return res.status(403).json({ error: 'Audio-Datei nicht gefunden oder kein Zugriff.' });
      }

      if (row.file_key && row.file_key.startsWith('bands/') && !row.file_key.includes('..')) {
        try {
          await deleteB2Object({
            host: b2.host,
            region: b2.region,
            bucket: b2.bucket,
            key: row.file_key,
            keyId: b2.keyId,
            appKey: b2.appKey,
          });
        } catch (err) {
          console.error('B2 delete error:', err);
        }
      }

      await fetch(`${auth.supabaseUrl}/rest/v1/audio_files?id=eq.${audioFileId}`, {
        method: 'DELETE',
        headers,
      });

      return res.status(200).json({ deleted: true });
    }

    return res.status(400).json({ error: 'Unbekannte Aktion.' });
  } catch (err) {
    return res.status(500).json({
      error: 'Serverfehler in /api/audio: ' + (err && err.message ? err.message : 'Unbekannt'),
    });
  }
};
