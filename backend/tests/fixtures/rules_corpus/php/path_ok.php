<?php
$allowed = ['home', 'about'];
$page = in_array($_GET['page'] ?? '', $allowed, true) ? $_GET['page'] : 'home';
include "pages/" . $page . ".php";
echo file_get_contents("invoices/" . basename($_GET['file']));
