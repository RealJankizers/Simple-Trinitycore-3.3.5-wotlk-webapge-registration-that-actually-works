<?php
// Database connection
$servername = "127.0.0.1";
$username = "root"; 
$password = "YOURDBPASSWORD"; 
$dbname = "auth"; 

$conn = new mysqli($servername, $username, $password, $dbname);

// Check connection
if ($conn->connect_error) {
    die("Connection failed: " . $conn->connect_error);
}

// Function to calculate the SRP6 verifier
function CalculateSRP6Verifier($username, $password, $salt)
{
    // algorithm constants
    $g = gmp_init(7);
    $N = gmp_init('894B645E89E1535BBDAD5B8B290650530801B18EBFBF5E8FAB3C82872A3E9BB7', 16);
    
    // calculate first hash
    $h1 = sha1(strtoupper($username . ':' . $password), TRUE);
    
    // calculate second hash
    $h2 = sha1($salt.$h1, TRUE);
    
    // convert to integer (little-endian)
    $h2 = gmp_import($h2, 1, GMP_LSW_FIRST);
    
    // g^h2 mod N
    $verifier = gmp_powm($g, $h2, $N);
    
    // convert back to a byte array (little-endian)
    $verifier = gmp_export($verifier, 1, GMP_LSW_FIRST);
    
    // pad to 32 bytes, remember that zeros go on the end in little-endian!
    $verifier = str_pad($verifier, 32, chr(0), STR_PAD_RIGHT);
    
    // done!
    return $verifier;
}

// Handle form submission
if ($_SERVER["REQUEST_METHOD"] == "POST") {
    $username = mysqli_real_escape_string($conn, $_POST['username']);
    $email = mysqli_real_escape_string($conn, $_POST['email']);
    $password = mysqli_real_escape_string($conn, $_POST['password']);

    // Generate a random 32-byte salt (for password hashing)
    $salt = random_bytes(32);  // 32 bytes random salt (binary)

    // Calculate the verifier using this salt
    $verifier = CalculateSRP6Verifier($username, $password, $salt);

    // Hash the password with SHA-256 and the salt
    $shaPassHash = hash('sha256', $salt . $password);  // SHA-256 hash of password + salt

    // Insert the salt, password hash, and verifier into the database
    $insertQuery = "INSERT INTO account (username, sha_pass_hash, salt, verifier, email, locked) 
                    VALUES (?, ?, ?, ?, ?, ?)";

    // Prepare the statement
    $locked = 0;  // Account unlocked by default (set to 0)
    $stmt = $conn->prepare($insertQuery);
    $stmt->bind_param("sssssi", $username, $shaPassHash, $salt, $verifier, $email, $locked);

    // Execute the query and check if the insertion was successful
    if ($stmt->execute()) {
        echo "Account created successfully!";
    } else {
        echo "Error: " . $stmt->error;
    }

    $stmt->close();
    $conn->close();
}
?>

<!-- HTML form for account registration -->
<form action="register.php" method="POST">
    <label for="username">Username:</label><br>
    <input type="text" name="username" required><br><br>

    <label for="email">Email:</label><br>
    <input type="email" name="email" required><br><br>

    <label for="password">Password:</label><br>
    <input type="password" name="password" required><br><br>

    <input type="submit" value="Register">
</form>
