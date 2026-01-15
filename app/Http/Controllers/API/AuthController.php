<?php

namespace App\Http\Controllers\API;

use Hash;
// use App\Mail\VerifyUser;
use Carbon\Carbon;
use App\Models\User;
use App\Models\AuthToken;
// use Illuminate\Support\Facades\Mail;
// use Illuminate\Support\Facades\Crypt;
// use Illuminate\Auth\Events\Registered;
use Illuminate\Support\Str;
use Illuminate\Http\Request;
use App\Http\Controllers\Controller;
use Illuminate\Support\Facades\Auth;
use Illuminate\Validation\ValidationException;



class AuthController extends Controller
{
    public function register(Request $request)
    {
        $request->validate([
            'name'     => 'required|string|max:100',
            'email'    => 'required|email|unique:users,email',
            'password' => 'required|string|min:6|confirmed',
        ]);

        $user = User::create([
            'name'     => $request->name,
            'email'    => $request->email,
            'password' => Hash::make($request->password),
            'role'     => 'user',
        ]);
        $user->sendEmailVerificationNotification();
        //
//         $link=Crypt::encryptString($user->email);
//         $link = url('link/'.$link);
// Mail::to($user->email)->send(new VerifyUser($link));

        //

        return response()->json([
            'status'  => true,
            'message' => 'Registration successful. Please verify your email before login.'
        ], 201);
    }
    /*login ...................................................................................... */
    public function login(Request $request)
{
    try {
         $request->validate([
        'email'    => 'required|email',
        'password' => 'required|string',
    ]);

    $user = User::where('email', $request->email)->first();

    if (!$user || !Hash::check($request->password, $user->password)) {
        return response()->json([
            'message' => 'Invalid credentials'
        ], 401);
    }

    // EMAIL VERIFICATION CHECK
    if (!$user->hasVerifiedEmail()) {
        return response()->json([
            'message' => 'Please verify your email before login'
        ], 403);
    }

    //  SESSION SECURITY
    // Auth::login($user);
    // $request->session()->regenerate();
    
    // TOKEN GENERATION
    $accessToken  = bin2hex(random_bytes(32));
    $refreshToken = bin2hex(random_bytes(32));
    // ..............delte old tokens
       AuthToken::where('user_id', $user->id)
             ->where('refresh_expires_at', '<=', Carbon::now())
             ->delete();
        
        AuthToken::create([
            'user_id'             => $user->id,
            'access_token'        => $accessToken,
            'refresh_token'       => $refreshToken,
            // 'access_token'        => hash('sha256', $accessToken),
           // 'refresh_token'       => hash('sha256', $refreshToken),
            'access_expires_at'   => Carbon::now()->addMinutes(2),
            'refresh_expires_at'  => Carbon::now()->addDays(7),
        ]);

        return response()->json([
            'message' => 'Login successful',
            'access_token'  => $accessToken,
            'refresh_token' => $refreshToken,
            'role' => $user->role
        ])->cookie(
    'refresh_token',
    $refreshToken,
    60 * 24 * 7, // 7 days
    '/',
    null,
    false, // true kry gy production me
    true  // httpOnly XSS safe
);
    } catch (\Exception $e) {
        return response()->json([
            'message' => 'Server error',
            'error'   => $e->getMessage()
        ], 500);
    }
 }
     /*refresh-token...................................................................................... */
      public function refreshToken(Request $request)
      {
        $refreshToken = $request->cookie('refresh_token');

         if (!$refreshToken) {
        return response()->json([
            'message' => 'Refresh token missing'
        ], 401);
    }
     // $hashedRefresh = hash('sha256', $refreshToken);
       // HIGHLIGHT: Fetch refresh token that is still valid
        $authToken = AuthToken::where('refresh_token', $refreshToken)
            ->where('refresh_expires_at', '>', Carbon::now())
            ->first();

    if (!$authToken) {
        return response()->json(['message' => 'Invalid refresh token'], 401);
    }
    //new access token generate
     $newAccessToken = bin2hex(random_bytes(32));

    $authToken->update([
        'access_token'        =>  $newAccessToken,
        // 'access_token' => hash('sha256', $newAccessToken),
        'access_expires_at' => Carbon::now()->addMinutes(2),
    ]);

    return response()->json([
        'access_token' => $newAccessToken
    ]);

  }
       /*logout...................................................................................... */

  public function logout(Request $request)
{
    $token = $request->bearerToken();

  if($token){
        // $hashed = hash('sha256', $token);
    AuthToken::where('access_token', $token)->delete();
  }

    // auth()->logout();
    // $request->session()->invalidate();
    // $request->session()->regenerateToken();

    return response()->json([
        'message' => 'Logged out successfully'
    ])->withoutCookie('refresh_token');
}



}
