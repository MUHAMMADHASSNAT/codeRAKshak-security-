<?php
include 'db.php';
if (isset($_POST['save'])) {
    $name = mysqli_real_escape_string($conn, $_POST['name']);
    if ($name !== '') {
        mysqli_query($conn, "UPDATE shop SET name = '$name' WHERE id = 1");
    }
}
