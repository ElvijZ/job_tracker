<?php
// Set a known password for a user and make them an admin.
// Usage (from the docker/ folder):
//   docker compose exec app php bin/set_admin_password.php <username> <new-password>
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

if ($argc !== 3) {
    fwrite(STDERR, "Usage: php bin/set_admin_password.php <username> <new-password>\n");
    exit(1);
}

[, $username, $password] = $argv;

require __DIR__ . '/../backend/validators.php';

if (!is_valid_password_policy($password)) {
    fwrite(STDERR, "Password needs 8+ characters with a lowercase letter, an uppercase letter and a digit.\n");
    exit(1);
}

require __DIR__ . '/../db/conn/connection.php';

$stmt = $conn->prepare('UPDATE users SET password_hash = :password_hash, is_admin = 1 WHERE username = :username');
$stmt->execute([
    ':password_hash' => password_hash($password, PASSWORD_DEFAULT),
    ':username' => $username,
]);

if ($stmt->rowCount() === 0) {
    $exists = $conn->prepare('SELECT 1 FROM users WHERE username = :username');
    $exists->execute([':username' => $username]);
    if ($exists->fetchColumn() === false) {
        fwrite(STDERR, "No user named '$username'.\n");
        exit(1);
    }
}

echo "Password set and admin enabled for '$username'.\n";
