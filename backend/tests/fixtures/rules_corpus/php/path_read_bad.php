<?php
$name = $_GET['file'];
echo file_get_contents("invoices/" . $name);
