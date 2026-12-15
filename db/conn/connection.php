<?php
// DB settings come from the environment (set in docker/docker-compose.yml from docker/.env).
function required_env(string $name): string {
    $value = getenv($name);
    if ($value === false || $value === '') {
        throw new RuntimeException("Missing required environment variable: $name");
    }
    return $value;
}

// No try/catch: if the database is unreachable the request stops here instead of
// continuing with a missing $conn.
$conn = new PDO(
    'mysql:host=' . required_env('DB_HOST') . ';dbname=' . required_env('DB_NAME') . ';charset=utf8mb4',
    required_env('DB_USER'),
    required_env('DB_PASS'),
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]
);
