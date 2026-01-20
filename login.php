<?php
header("Content-Type: application/json");

$data = json_decode(file_get_contents("php://input"), true);
$users = json_decode(file_get_contents("data/users.json"), true);

$username = $data["username"] ?? "";
$password = $data["password"] ?? "";

foreach($users as $user){
    if($user["username"] === $username && $user["password"] === $password){

        $header = base64_encode(json_encode([
            "alg" => "HS256",
            "typ" => "JWT"
        ]));

        $payload = base64_encode(json_encode([
            "username" => $user["username"],
            "role" => $user["role"],
            "exp" => time() + 3600
        ]));

        $secret = "jwtsecret";
        $signature = base64_encode(
            hash_hmac("sha256", "$header.$payload", $secret, true)
        );

        $token = "$header.$payload.$signature";

        echo json_encode([
            "token" => $token
        ]);
        exit;
    }
}

http_response_code(401);
echo json_encode(["error" => "Login gagal"]);
