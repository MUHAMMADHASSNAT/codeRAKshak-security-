<?php
$cacheKey = md5($_POST['search']);
$avatar = "https://example.com/avatar/" . md5(strtolower($email));
