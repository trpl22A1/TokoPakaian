<?php
header("Content-Type: application/json");

$headers = getallheaders();
$auth = $headers["Authorization"] ?? "";

if(!$auth){
    http_response_code(401);
    echo json_encode(["error" => "Token kosong"]);
    exit;
}

$token = str_replace("Bearer ","",$auth);
$parts = explode(".",$token);

if(count($parts) !== 3){
    http_response_code(401);
    echo json_encode(["error" => "Token invalid"]);
    exit;
}

list($h,$p,$s) = $parts;
$secret = "jwtsecret";

$verify = base64_encode(
    hash_hmac("sha256", "$h.$p", $secret, true)
);

if($verify !== $s){
    http_response_code(401);
    echo json_encode(["error" => "Signature salah"]);
    exit;
}

$data = json_decode(base64_decode($p), true);

if($data["exp"] < time()){
    http_response_code(401);
    echo json_encode(["error" => "Token expired"]);
    exit;
}

$GLOBALS["user"] = $data;

/* ===== ROLE FUNCTIONS ===== */

function onlyAdmin(){
    if($GLOBALS["user"]["role"] !== "admin"){
        http_response_code(403);
        echo json_encode(["error" => "Akses hanya untuk admin"]);
        exit;
    }
}

function adminOrStaff(){
    if(!in_array($GLOBALS["user"]["role"], ["admin","staff"])){
        http_response_code(403);
        echo json_encode(["error" => "Akses ditolak"]);
        exit;
    }
}
