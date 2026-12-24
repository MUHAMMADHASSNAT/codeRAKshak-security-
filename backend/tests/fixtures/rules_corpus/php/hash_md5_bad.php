<?php
$password = $_POST['password'];
$hash = md5($password);
$db->query("UPDATE users SET pass = '$hash'");
