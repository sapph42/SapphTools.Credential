namespace SapphTools.Credential; 
public class CredentialException : Exception {
    public CredentialExceptionReason Reason { get; init; }
    public CredentialException() : base() { }
    public CredentialException(string message, CredentialExceptionReason reason) : base(message) {
        Reason = reason;
    }
    public CredentialException(string message, Exception innerException) : base(message, innerException) { }
}
public enum CredentialExceptionReason {
    NoUsername,
    BadPassword,
    Unknown
}