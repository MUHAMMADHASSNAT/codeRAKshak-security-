<?php
$name = $_FILES['doc']['name'];
if (preg_match('/\.(pdf|docx)$/i', $name)) {
    move_uploaded_file($_FILES['doc']['tmp_name'], "docs/" . uniqid() . "_" . $name);
}
