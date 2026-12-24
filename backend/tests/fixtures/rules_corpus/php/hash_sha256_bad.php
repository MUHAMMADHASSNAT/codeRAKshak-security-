<?php
function make_hash($user_password) {
    return hash('sha256', $user_password);
}
