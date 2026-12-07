namespace SapphTools.Credential; 
public class PrivacyException : Exception {
    public PrivacyException() : base() { }
    public PrivacyException(string? message) : base(message) { }
    public PrivacyException(string? message, Exception? innerException) : base(message, innerException) { }
}
