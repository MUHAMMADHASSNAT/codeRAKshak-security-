<?php
// Deliberately vulnerable test fixture for CodeRakshak tests. Do not deploy.
$conn = mysqli_connect("localhost", "root", "", "shop");

$user = $_GET['user'];
$result = mysqli_query($conn, "SELECT * FROM users WHERE name = '" . $user . "'");

echo "Welcome " . $_GET['name'];

$hash = md5($_POST['password']);

$page = $_GET['page'];
include($page);
