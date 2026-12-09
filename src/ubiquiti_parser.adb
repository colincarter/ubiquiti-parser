with Ada.Command_Line;
with Ada.Exceptions;
with Ada.Text_IO;
with Ubiquiti;
with Ubiquiti.Sample;

--  Parses the sample discovery packet and prints its addresses.
procedure Ubiquiti_Parser is
   use Ubiquiti;
begin
   declare
      Result : constant Packet := Parse (Ubiquiti.Sample.Sample_Packet);
   begin
      for Address of Result.Addresses loop
         Ada.Text_IO.Put_Line (Image (Address));
      end loop;
   end;
exception
   when E : Too_Short | Length_Past_Buffer | Empty_V1 | Truncated_Field_Header
          | Truncated_Field | Short_IP_Info | Unsupported =>
      Ada.Text_IO.Put_Line
        (Ada.Text_IO.Standard_Error,
         "Failed to parse: " & Ada.Exceptions.Exception_Name (E) & ": "
         & Ada.Exceptions.Exception_Message (E));
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
end Ubiquiti_Parser;
