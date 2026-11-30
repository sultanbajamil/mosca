using System.Security.Cryptography;
class Auth { void Run() { using var h = MD5.Create(); using var r = RSA.Create(); } }
