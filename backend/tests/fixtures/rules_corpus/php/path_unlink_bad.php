<?php
if (isset($_POST['remove'])) {
    $file = "uploads/" . $_POST['file'];
    unlink($file);
}
