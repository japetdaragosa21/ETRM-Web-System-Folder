
<?php
session_start();
require_once __DIR__ . '/config/db.php';

$error = '';
$success = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $full_name = trim($_POST['full_name'] ?? '');
    $email = trim($_POST['email'] ?? '');
    $contact_number = trim($_POST['contact_number'] ?? '');
    $password = $_POST['password'] ?? '';
    $confirm_password = $_POST['confirm_password'] ?? '';

    if (
        $full_name === '' ||
        $email === '' ||
        $password === '' ||
        $confirm_password === ''
    ) {
        $error = 'Please complete all required fields.';
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $error = 'Invalid email address.';
    } elseif ($password !== $confirm_password) {
        $error = 'Passwords do not match.';
    } elseif (strlen($password) < 8) {
        $error = 'Password must be at least 8 characters.';
    } else {

        $stmt = $pdo->prepare("SELECT user_id FROM users WHERE email = ?");
        $stmt->execute([$email]);

        if ($stmt->fetch()) {
            $error = 'Email already registered.';
        } else {

            $hashed_password = password_hash($password, PASSWORD_DEFAULT);

            $stmt = $pdo->prepare(
                "INSERT INTO users
                (full_name, email, password, role, contact_number)
                VALUES (?, ?, ?, 'employee', ?)"
            );

            $stmt->execute([
                $full_name,
                $email,
                $hashed_password,
                $contact_number
            ]);

            $success = 'Account created successfully! You may now login.';
        }
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Create Account - ETRM</title>
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>

<main>
    <section class="login-container">
        <div class="login-box">

            <h1>Create Account</h1>
            <p>Register to access Employee Task & Resource Management.</p>

            <?php if ($error !== ''): ?>
                <p style="color:red;">
                    <?= htmlspecialchars($error) ?>
                </p>
            <?php endif; ?>

            <?php if ($success !== ''): ?>
                <p style="color:green;">
                    <?= htmlspecialchars($success) ?>
                </p>
                <a href="index.php">Go to Login</a>
            <?php else: ?>

            <form action="register.php" method="post">

                <label for="full_name">Full Name</label>
                <div class="field">
                    <input type="text" id="full_name"
                        name="full_name"
                        placeholder="Enter your full name"
                        value="<?= htmlspecialchars($full_name ?? '') ?>"
                        required>
                </div>

                <label for="email">Email</label>
                <div class="field">
                    <input type="email" id="email"
                        name="email"
                        placeholder="Enter your email"
                        value="<?= htmlspecialchars($email ?? '') ?>"
                        required>
                </div>

                <label for="contact_number">Contact Number</label>
                <div class="field">
                    <input type="text" id="contact_number"
                        name="contact_number"
                        placeholder="Enter your contact number"
                        value="<?= htmlspecialchars($contact_number ?? '') ?>">
                </div>

                <label for="password">Password</label>
                <div class="field">
                    <input type="password" id="password"
                        name="password"
                        placeholder="Minimum 8 characters"
                        required>
                </div>

                <label for="confirm_password">Confirm Password</label>
                <div class="field">
                    <input type="password" id="confirm_password"
                        name="confirm_password"
                        placeholder="Confirm your password"
                        required>
                </div>

                <button class="submit" type="submit">
                    Create Account
                </button>

            </form>

            <div class="register">
                Already have an account?
                <a href="index.php">Login here</a>
            </div>

            <?php endif; ?>

        </div>
    </section>
</main>

</body>
</html>
