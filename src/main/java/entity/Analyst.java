package entity;

import java.util.regex.Pattern;

/** A SOC analyst who gets paged for and works incidents. Maps to the Analyst table. */
public class Analyst {

    private static final Pattern EMAIL = Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");

    private int analystId;
    private String firstName;
    private String lastName;
    private String email;

    public Analyst() {
    }

    public Analyst(int analystId, String firstName, String lastName, String email) {
        setAnalystId(analystId);
        setFirstName(firstName);
        setLastName(lastName);
        setEmail(email);
    }

    public String getFullName() {
        return firstName + " " + lastName;
    }

    public int getAnalystId() {
        return analystId;
    }

    public void setAnalystId(int analystId) {
        this.analystId = Checks.requireNonNegative(analystId, "AnalystID");
    }

    public String getFirstName() {
        return firstName;
    }

    public void setFirstName(String firstName) {
        this.firstName = Checks.requireText(firstName, "FirstName", 50);
    }

    public String getLastName() {
        return lastName;
    }

    public void setLastName(String lastName) {
        this.lastName = Checks.requireText(lastName, "LastName", 50);
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        String value = Checks.requireText(email, "Email", 100).toLowerCase();
        if (!EMAIL.matcher(value).matches()) {
            throw new IllegalArgumentException("Email '" + email + "' is not a valid address");
        }
        this.email = value;
    }

    @Override
    public String toString() {
        return "Analyst{id=" + analystId + ", name='" + getFullName() + "', email=" + email + "}";
    }
}
