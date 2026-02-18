<?php

// Basic Security Measures


// Restrict access to local requests only (optional but recommended)
if (!in_array($_SERVER['REMOTE_ADDR'], ['127.0.0.1', '::1'])) {
    die("Access denied.");
}

// Hide phpinfo unless explicitly enabled
$showPhpInfo = isset($_GET['phpinfo']) && $_GET['phpinfo'] === '1';


// User Agent Parsing Function

function parseUserAgent($uagent) {
    $browser = "Unknown Browser";
    $platform = "Unknown OS";

    // Detect OS
    if (preg_match('/linux/i', $uagent)) {
        $platform = 'Linux';
    } elseif (preg_match('/macintosh|mac os x/i', $uagent)) {
        $platform = 'Mac OS';
    } elseif (preg_match('/windows|win32/i', $uagent)) {
        $platform = 'Windows';
    }

    // Detect Browser
    if (preg_match('/MSIE/i', $uagent) && !preg_match('/Opera/i', $uagent)) {
        $browser = 'Internet Explorer';
    } elseif (preg_match('/Firefox/i', $uagent)) {
        $browser = 'Mozilla Firefox';
    } elseif (preg_match('/Chrome/i', $uagent)) {
        $browser = 'Google Chrome';
    } elseif (preg_match('/Safari/i', $uagent)) {
        $browser = 'Apple Safari';
    } elseif (preg_match('/Opera/i', $uagent)) {
        $browser = 'Opera';
    } elseif (preg_match('/Netscape/i', $uagent)) {
        $browser = 'Netscape';
    }

    return [
        'platform' => $platform,
        'browser' => $browser
    ];
}

$userAgent = $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown';
$parsedUA = parseUserAgent($userAgent);

?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Server Dashboard</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            background: #f4f6f9;
            margin: 0;
            padding: 20px;
        }
        h1 {
            background: #2c3e50;
            color: white;
            padding: 15px;
            border-radius: 5px;
        }
        .section {
            background: white;
            padding: 20px;
            margin: 15px 0;
            border-radius: 8px;
            box-shadow: 0 2px 5px rgba(0,0,0,0.1);
        }
        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 10px;
        }
        table td {
            padding: 8px;
            border-bottom: 1px solid #ddd;
        }
        .btn {
            display: inline-block;
            padding: 10px 15px;
            background: #3498db;
            color: white;
            text-decoration: none;
            border-radius: 5px;
            margin-top: 10px;
        }
        .btn:hover {
            background: #2980b9;
        }
    </style>
</head>
<body>

<h1>Server Dashboard</h1>

<div class="section">
    <h2>Server Information</h2>
    <table>
        <tr><td><strong>Server Software:</strong></td><td><?= htmlspecialchars($_SERVER['SERVER_SOFTWARE']) ?></td></tr>
        <tr><td><strong>Server IP:</strong></td><td><?= htmlspecialchars($_SERVER['SERVER_ADDR']) ?></td></tr>
        <tr><td><strong>Server Port:</strong></td><td><?= htmlspecialchars($_SERVER['SERVER_PORT']) ?></td></tr>
        <tr><td><strong>Script Name:</strong></td><td><?= htmlspecialchars($_SERVER['SCRIPT_NAME']) ?></td></tr>
        <tr><td><strong>Script Path:</strong></td><td><?= htmlspecialchars($_SERVER['SCRIPT_FILENAME']) ?></td></tr>
    </table>
</div>

<div class="section">
    <h2>Client Information</h2>
    <table>
        <tr><td><strong>Client IP:</strong></td><td><?= htmlspecialchars($_SERVER['REMOTE_ADDR']) ?></td></tr>
        <tr><td><strong>User Agent:</strong></td><td><?= htmlspecialchars($userAgent) ?></td></tr>
        <tr><td><strong>Parsed Browser:</strong></td><td><?= $parsedUA['browser'] ?></td></tr>
        <tr><td><strong>Operating System:</strong></td><td><?= $parsedUA['platform'] ?></td></tr>
    </table>
</div>

<div class="section">
    <h2>Environment Variables</h2>
    <table>
        <?php foreach ($_ENV as $key => $value): ?>
            <tr>
                <td><strong><?= htmlspecialchars($key) ?></strong></td>
                <td><?= htmlspecialchars($value) ?></td>
            </tr>
        <?php endforeach; ?>
    </table>
</div>

<div class="section">
    <h2>PHP Configuration</h2>
    <p>⚠️ phpinfo() can expose sensitive information. Use only in development.</p>
    <a class="btn" href="?phpinfo=1">Show phpinfo()</a>

    <?php if ($showPhpInfo): ?>
        <div style="margin-top:20px;">
            <?php phpinfo(); ?>
        </div>
    <?php endif; ?>
</div>

</body>
</html>