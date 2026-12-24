<?php
require 'lib/csrf.php';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf_or_die();
    $pdo->prepare("DELETE FROM cart WHERE id = ?")->execute([$_POST['id']]);
}
