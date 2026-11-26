<?php
$db_user = getenv('DB_USER') ?: 'root';
$db_pass = getenv('DB_PASS') ?: '';
$conn = new mysqli("localhost", $db_user, $db_pass, "shop");
$action = $_GET['action'] ?? '';

if ($action == 'product') {
    $id = $_GET['id'];
    $stmt = $conn->prepare("SELECT * FROM products WHERE id = ?");
    $stmt->bind_param("i", $id);
    $stmt->execute();
    $res = $stmt->get_result();
    while ($row = $res->fetch_assoc()) {
        echo "<h2>" . htmlspecialchars($row['name'], ENT_QUOTES, 'UTF-8') . "</h2>";
    }
}

if ($action == 'comment') {
    echo "<div>" . htmlspecialchars($_POST['comment'], ENT_QUOTES, 'UTF-8') . "</div>";
}

if ($action == 'page') {
    $p = basename($_GET['p']);
    if (file_exists("pages/" . $p . ".php")) {
        include("pages/" . $p . ".php");
    } else {
        http_response_code(404);
        echo "Page not found";
    }
}

if ($action == 'upload') {
    $ext = pathinfo($_FILES['f']['name'], PATHINFO_EXTENSION);
    if (!in_array(strtolower($ext), ['jpg', 'jpeg', 'png', 'gif'])) { die('Invalid file type'); }
    $safe_name = bin2hex(random_bytes(16)) . '.' . $ext;
    move_uploaded_file($_FILES['f']['tmp_name'], "uploads/" . $safe_name);
    echo "uploaded";
}

if ($action == 'ping') {
    $ip = filter_var($_GET['ip'], FILTER_VALIDATE_IP);
    if ($ip) {
        echo shell_exec("ping -c 1 " . escapeshellarg($ip));
    } else {
        echo "Geçersiz IP adresi";
    }
}

if ($action == 'register') {
    $hash = password_hash($_POST['password'], PASSWORD_DEFAULT);
    $stmt = $conn->prepare("INSERT INTO users (name, pw) VALUES (?, ?)");
    $stmt->bind_param("ss", $_POST['name'], $hash);
    $stmt->execute();
}

if ($action == 'unserialize') {
    $obj = null; // Güvenlik nedeniyle unserialize kaldırıldı
}

if ($action == 'debug') {
    // phpinfo() çağrısı kaldırıldı, bilgi sızıntısı engellendi
}

if ($action == 'redirect') {
    $url = $_GET['url'] ?? '';
    if (filter_var($url, FILTER_VALIDATE_URL) && parse_url($url, PHP_URL_HOST) === $_SERVER['HTTP_HOST']) {
        header("Location: " . $url);
    } else {
        http_response_code(400);
        exit('Geçersiz yönlendirme adresi');
    }
}
?>
