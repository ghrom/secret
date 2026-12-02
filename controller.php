<?php
/**
 * One-Time Secret API — Zero-Knowledge Backend
 * Server stores only ciphertext. Never sees plaintext or keys.
 */

// Errors: details go to the server log only; clients get a generic JSON
// error (messages can contain server paths).
function fail_internal($msg) {
    error_log('secret controller: ' . $msg);
    http_response_code(500);
    echo json_encode(['error' => 'server error']);
    exit;
}
set_error_handler(function($errno, $errstr, $errfile, $errline) {
    fail_internal("$errstr at line $errline");
});
set_exception_handler(function($e) {
    fail_internal($e->getMessage() . ' at line ' . $e->getLine());
});

header('Content-Type: application/json');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header("Content-Security-Policy: default-src 'none'; frame-ancestors 'none'");
header('Cache-Control: no-store');
header('Referrer-Policy: no-referrer');

// Client IP for rate limiting. Behind a reverse proxy on the same host or
// private network, REMOTE_ADDR is the proxy, so every visitor would share one
// limit. Trust the proxy's X-Real-IP / X-Forwarded-For only in that case.
function client_ip() {
    $peer = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    $public = filter_var($peer, FILTER_VALIDATE_IP,
        FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
    if ($public) return $peer;
    $real = $_SERVER['HTTP_X_REAL_IP'] ?? '';
    if (filter_var($real, FILTER_VALIDATE_IP)) return $real;
    $xff = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? '';
    if ($xff !== '') {
        $parts = array_map('trim', explode(',', $xff));
        $last = end($parts);  // the entry our own proxy appended
        if (filter_var($last, FILTER_VALIDATE_IP)) return $last;
    }
    return $peer;
}

$DB_FILE = __DIR__ . '/model.sqlite';
$MAX_SIZE = 102400; // 100KB
$EXPIRY = 86400;    // 24 hours
$RATE_LIMIT = 20;   // creates per IP per hour

function db() {
    global $DB_FILE;
    static $conn = null;
    if ($conn) return $conn;

    // Check directory is writable before trying to create DB
    $dir = dirname($DB_FILE);
    if (!is_writable($dir)) {
        throw new RuntimeException("Directory $dir is not writable by web server");
    }

    $conn = new SQLite3($DB_FILE);
    $conn->busyTimeout(2000);
    $conn->exec('PRAGMA journal_mode=WAL');
    $conn->exec('CREATE TABLE IF NOT EXISTS secrets (
        id TEXT PRIMARY KEY,
        ciphertext TEXT NOT NULL,
        iv TEXT NOT NULL,
        created_at INTEGER NOT NULL
    )');
    $conn->exec('CREATE TABLE IF NOT EXISTS rate_limits (
        ip TEXT NOT NULL,
        created_at INTEGER NOT NULL
    )');
    return $conn;
}

function cleanup() {
    $cutoff = time() - $GLOBALS['EXPIRY'];
    $db = db();
    $db->exec("DELETE FROM secrets WHERE created_at < $cutoff");
    $db->exec("DELETE FROM rate_limits WHERE created_at < " . (time() - 3600));
}

function check_rate_limit($ip) {
    global $RATE_LIMIT;
    $db = db();
    $stmt = $db->prepare('SELECT COUNT(*) FROM rate_limits WHERE ip = :ip AND created_at > :since');
    $stmt->bindValue(':ip', $ip, SQLITE3_TEXT);
    $stmt->bindValue(':since', time() - 3600, SQLITE3_INTEGER);
    $count = $stmt->execute()->fetchArray()[0];
    return $count < $RATE_LIMIT;
}

function record_rate_limit($ip) {
    $db = db();
    $stmt = $db->prepare('INSERT INTO rate_limits (ip, created_at) VALUES (:ip, :time)');
    $stmt->bindValue(':ip', $ip, SQLITE3_TEXT);
    $stmt->bindValue(':time', time(), SQLITE3_INTEGER);
    $stmt->execute();
}

cleanup();

$method = $_SERVER['REQUEST_METHOD'];
$ip = client_ip();

// GET — retrieve and delete
if ($method === 'GET' && isset($_GET['id'])) {
    $id = preg_replace('/[^a-f0-9]/', '', $_GET['id']);
    if (strlen($id) !== 32) {
        http_response_code(400);
        echo json_encode(['error' => 'invalid id']);
        exit;
    }
    $db = db();
    // Read and delete in one write transaction, so two simultaneous requests
    // cannot both get the secret.
    $db->exec('BEGIN IMMEDIATE');
    $stmt = $db->prepare('SELECT ciphertext, iv FROM secrets WHERE id = :id');
    $stmt->bindValue(':id', $id, SQLITE3_TEXT);
    $row = $stmt->execute()->fetchArray(SQLITE3_ASSOC);
    if ($row) {
        $del = $db->prepare('DELETE FROM secrets WHERE id = :id');
        $del->bindValue(':id', $id, SQLITE3_TEXT);
        $del->execute();
    }
    $db->exec('COMMIT');
    if (!$row) {
        http_response_code(404);
        echo json_encode(['error' => 'not found']);
        exit;
    }
    echo json_encode($row);
    exit;
}

// POST — store
if ($method === 'POST') {
    if (!check_rate_limit($ip)) {
        http_response_code(429);
        echo json_encode(['error' => 'rate limit exceeded, try again later']);
        exit;
    }
    $body = file_get_contents('php://input');
    if (strlen($body) > $MAX_SIZE) {
        http_response_code(413);
        echo json_encode(['error' => 'payload too large (max 100KB)']);
        exit;
    }
    $data = json_decode($body, true);
    if (!is_array($data) || empty($data['ciphertext']) || empty($data['iv'])
        || !is_string($data['ciphertext']) || !is_string($data['iv'])) {
        http_response_code(400);
        echo json_encode(['error' => 'missing ciphertext or iv']);
        exit;
    }
    $id = bin2hex(random_bytes(16));
    $db = db();
    $stmt = $db->prepare('INSERT INTO secrets (id, ciphertext, iv, created_at) VALUES (:id, :ct, :iv, :time)');
    $stmt->bindValue(':id', $id, SQLITE3_TEXT);
    $stmt->bindValue(':ct', $data['ciphertext'], SQLITE3_TEXT);
    $stmt->bindValue(':iv', $data['iv'], SQLITE3_TEXT);
    $stmt->bindValue(':time', time(), SQLITE3_INTEGER);
    $stmt->execute();
    record_rate_limit($ip);
    echo json_encode(['id' => $id]);
    exit;
}

// DELETE — cancel
if ($method === 'DELETE' && isset($_GET['id'])) {
    $id = preg_replace('/[^a-f0-9]/', '', $_GET['id']);
    if (strlen($id) !== 32) {
        http_response_code(400);
        echo json_encode(['error' => 'invalid id']);
        exit;
    }
    $db = db();
    $stmt = $db->prepare('DELETE FROM secrets WHERE id = :id');
    $stmt->bindValue(':id', $id, SQLITE3_TEXT);
    $stmt->execute();
    echo json_encode(['ok' => true]);
    exit;
}

http_response_code(405);
echo json_encode(['error' => 'method not allowed']);
