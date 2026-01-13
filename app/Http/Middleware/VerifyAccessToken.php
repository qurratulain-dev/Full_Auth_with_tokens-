<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use App\Models\AuthToken;
use Carbon\Carbon;

class VerifyAccessToken
{
    /**
     * Handle an incoming request.
     *
     * @param  \Closure(\Illuminate\Http\Request): (\Symfony\Component\HttpFoundation\Response)  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        $token = $request->bearerToken();// bearerToken 
        if (!$token) {
            return response()->json(['message' => 'Access token required'], 401);
        }
        $auth = AuthToken::where('access_token', $token)
                 ->where('access_expires_at', '>', Carbon::now())
                 ->first();

        if (!$auth) {
            return response()->json(['message' => 'Invalid or expired token'], 401);
        }
        //user attached request
        $request->user = $auth->user;


        return $next($request);
    }
}
