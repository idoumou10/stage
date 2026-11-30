<?php
header("Content-Type: application/json; charset=utf-8");

// Répondre en JSON
function respond(bool $success, string $message, array $extra = []): void {
    echo json_encode(array_merge(["success" => $success, "message" => $message], $extra));
    exit;
}

// Accepter uniquement les requêtes POST
if ($_SERVER["REQUEST_METHOD"] !== "POST") {
    http_response_code(405);
    respond(false, "Méthode non autorisée.");
}

// "Se souvenir de moi" : la session dure 30 jours, sinon jusqu'à la fermeture du navigateur
$remember = isset($_POST["remember"]);
session_set_cookie_params([
    "lifetime" => $remember ? 60 * 60 * 24 * 30 : 0,
    "path"     => "/",
    "httponly" => true,
    "samesite" => "Lax",
]);
session_start();

// ===== Connexion à la base "login" =====
$host   = "localhost";
$dbname = "login";
$user   = "root";
$pass   = "";   // vide par défaut sur XAMPP

try {
    $pdo = new PDO("mysql:host=$host;dbname=$dbname;charset=utf8mb4", $user, $pass, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    ]);
} catch (PDOException $e) {
    http_response_code(500);
    respond(false, "Impossible de se connecter à la base de données.");
}

$email    = trim($_POST["email"] ?? "");
$password = $_POST["password"] ?? "";

if ($email === "" || $password === "") {
    respond(false, "Veuillez remplir tous les champs.");
}

if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    respond(false, "Adresse e-mail invalide.");
}

// La colonne "username" contient l'email
$stmt = $pdo->prepare("SELECT id, username, password FROM users WHERE username = :email LIMIT 1");
$stmt->execute([":email" => $email]);
$row = $stmt->fetch(PDO::FETCH_ASSOC);

// Vérification du mot de passe haché (bcrypt)
if ($row && password_verify($password, $row["password"])) {
    session_regenerate_id(true);
    $_SESSION["user_id"]  = $row["id"];
    $_SESSION["username"] = $row["username"];
    respond(true, "Connexion réussie.", ["redirect" => "backend/dashboard.php"]);
}

respond(false, "E-mail ou mot de passe incorrect.");