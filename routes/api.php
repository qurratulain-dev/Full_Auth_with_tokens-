<?php

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use App\Http\Controllers\API\AuthController;
// use Illuminate\Foundation\Auth\EmailVerificationRequest;
use App\Models\User;
// use Illuminate\Support\Facades\Hash;
use App\Http\Controllers\API\AdminController;
use App\Http\Controllers\API\UserController;
use App\Http\Middleware\VerifyAccessToken;
use App\Http\Middleware\RoleMiddleware;

Route::get('/user', function (Request $request) {
    return $request->user();
})->middleware('auth:sanctum');

Route::post('/register', [AuthController::class, 'register']);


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
Route::post('/login', [AuthController::class, 'login']);

Route::middleware([VerifyAccessToken::class])->group(function () {
    Route::get('/users', [UserController::class, 'index']);
});

Route::middleware([VerifyAccessToken::class, RoleMiddleware::class.':admin'])->group(function () {
    Route::get('/admin', [AdminController::class, 'dashboard']);
});
Route::post('/refresh-token', [AuthController::class, 'refresh-token']);
Route::post('/logout', [AuthController::class, 'logout'])
      ->middleware('access.token');


