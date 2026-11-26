<?php
function preview() {
    $name = $_GET['name'] ?? '';
    $path = __DIR__ . '/uploads/' . $name;
    return file_get_contents($path);
}
