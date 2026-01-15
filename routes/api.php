<?php

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use App\Http\Controllers\API\AuthController;
use App\Models\User;
use App\Http\Controllers\API\AdminController;
use App\Http\Controllers\API\UserController;
use App\Http\Middleware\VerifyAccessToken;
use App\Http\Middleware\RoleMiddleware;

// ---------------- PUBLIC ROUTES ----------------
Route::post('/register', [AuthController::class, 'register']);
Route::post('/login', [AuthController::class, 'login']);
Route::post('/refresh-token', [AuthController::class, 'refreshToken']);
Route::post('/logout', [AuthController::class, 'logout']);

// ---------------- EMAIL VERIFICATION ----------------
Route::get('/email/verify/{id}/{hash}', function (Request $request, $id, $hash) {

    $user = User::findOrFail($id);

    if (! hash_equals(
        sha1($user->getEmailForVerification()),
        $hash
    )) {
        abort(403, 'Invalid verification link');
    }

    if ($user->hasVerifiedEmail()) {
        return response()->json([
            'message' => 'Email already verified'
        ]);
    }

    $user->markEmailAsVerified();

    return response()->json([
        'message' => 'Email verified successfully'
    ]);

})->middleware(['signed'])->name('verification.verify');

// ---------------- PROTECTED USER ROUTES ----------------
Route::middleware([VerifyAccessToken::class])->group(function() {

    // Token validation route
    Route::get('/validate-token', function() {
        return response()->json(['message' => 'Token valid']);
    });

    // Example user route
    Route::get('/users', [UserController::class, 'index']);
    Route::get('/user-profile', [UserController::class, 'profile']); 
});

// ---------------- PROTECTED ADMIN ROUTES ----------------
Route::middleware([VerifyAccessToken::class, 'role:admin'])->group(function () {
    Route::get('/admin', [AdminController::class, 'dashboard']);
});
