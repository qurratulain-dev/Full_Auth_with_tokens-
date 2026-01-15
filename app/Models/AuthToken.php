<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class AuthToken extends Model
{
     protected $fillable = [
        'user_id', 'access_token', 'refresh_token',
        'access_expires_at', 'refresh_expires_at'
    ];
    public function user()
{
    return $this->belongsTo(User::class);
}

}
