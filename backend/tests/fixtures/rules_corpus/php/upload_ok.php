<?php
$ext = strtolower(pathinfo($_FILES['photo']['name'], PATHINFO_EXTENSION));
if (!in_array($ext, ['jpg', 'jpeg', 'png'], true)) {
    die('Only images are allowed');
}
$target = "uploads/" . bin2hex(random_bytes(16)) . "." . $ext;
move_uploaded_file($_FILES['photo']['tmp_name'], $target);
