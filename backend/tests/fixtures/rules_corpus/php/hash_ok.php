<?php
$hash = password_hash($_POST['password'], PASSWORD_DEFAULT);
$etag = md5($fileContents);
if (password_verify($_POST['password'], $row['hash'])) { echo "ok"; }
