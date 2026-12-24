<?php
move_uploaded_file($_FILES['f']['tmp_name'], "files/" . $_FILES['f']['name']);
