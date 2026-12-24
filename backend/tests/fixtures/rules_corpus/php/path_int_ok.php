<?php
$id = intval($_GET['invoice']);
readfile("invoices/invoice_" . $id . ".pdf");
