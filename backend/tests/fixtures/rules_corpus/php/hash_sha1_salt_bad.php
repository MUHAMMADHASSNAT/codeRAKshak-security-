<?php
$salt = "x9";
$stored = sha1($salt . $_POST['pwd']);
